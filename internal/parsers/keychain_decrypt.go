package parsers

import (
	"encoding/hex"
	"fmt"
	"os"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// kychKeychain is an opened, parsed "kych" keychain file (the legacy binary
// format used by ~/Library/Keychains/login.keychain-db and
// /Library/Keychains/System.keychain -- see keychain_kych_format.go). Call
// unlock before extracting records.
type kychKeychain struct {
	buf          []byte
	tables       map[uint32]*kychTableInfo
	schema       *kychDBSchema
	dbBlob       kychDBBlob
	blobBaseAddr int               // absolute offset of the DBBlob in buf
	dbKey        []byte            // 24-byte database key (nil until unlocked)
	keyList      map[string][]byte // SSGP label -> per-record key (empty until unlocked)
}

func openKychFile(path string) (*kychKeychain, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read keychain file: %w", err)
	}
	return parseKych(buf)
}

func parseKych(buf []byte) (*kychKeychain, error) {
	hdr, err := parseKychHeader(buf)
	if err != nil {
		return nil, err
	}
	if string(hdr.signature[:]) != kychSignature {
		return nil, fmt.Errorf("not a keychain file (bad signature)")
	}

	tableOffsets, err := parseKychSchema(buf, hdr.schemaOff)
	if err != nil {
		return nil, err
	}

	kc := &kychKeychain{
		buf:     buf,
		tables:  make(map[uint32]*kychTableInfo),
		keyList: make(map[string][]byte),
	}
	for _, off := range tableOffsets {
		if off == 0 {
			continue
		}
		absOffset := kychHeaderSize + int(off)
		ti, err := parseKychTable(buf, absOffset)
		if err != nil {
			continue
		}
		if _, exists := kc.tables[ti.tableID]; !exists {
			kc.tables[ti.tableID] = &ti
		}
	}

	schema, err := buildKychSchema(buf, kc.tables)
	if err != nil {
		return nil, fmt.Errorf("schema discovery: %w", err)
	}
	kc.schema = schema

	if err := kc.extractDBBlob(); err != nil {
		return nil, err
	}
	return kc, nil
}

func (kc *kychKeychain) extractDBBlob() error {
	metaTable, ok := kc.tables[kychTableMetadata]
	if !ok {
		return fmt.Errorf("metadata table not found")
	}
	kc.blobBaseAddr = metaTable.baseOffset + kychMetadataOffsetAdjustment
	if kc.blobBaseAddr+kychDBBlobSize > len(kc.buf) {
		return fmt.Errorf("db blob exceeds file size")
	}
	blob, err := parseKychDBBlob(kc.buf[kc.blobBaseAddr : kc.blobBaseAddr+kychDBBlobSize])
	if err != nil {
		return err
	}
	kc.dbBlob = blob
	return nil
}

// unlock derives the DB key from the account password and decrypts every
// symmetric key, so password/private-key records can subsequently be
// decrypted. Only supports DBBlob version v1 (0x100); macOS 26.4+ re-keys
// the login keychain to v2 (0x200), which cannot be unlocked offline from
// the keychain file and password alone.
func (kc *kychKeychain) unlock(password string) error {
	if kc.dbBlob.blobVersion != kychBlobVersionV1 {
		return fmt.Errorf(
			"unsupported keychain blob version for offline password unlock: blobVersion=0x%08X (only v1/0x%08X is supported; "+
				"this usually means macOS 26.4+ re-keyed the login keychain)",
			kc.dbBlob.blobVersion, kychBlobVersionV1)
	}
	masterKey := kychDeriveMasterKey(password, kc.dbBlob.salt)

	dbKey, err := kc.decryptDBKey(masterKey)
	if err != nil {
		return fmt.Errorf("wrong password or corrupt keychain: %w", err)
	}
	kc.dbKey = dbKey

	if err := kc.generateKeyList(); err != nil {
		kc.dbKey = nil
		kc.keyList = make(map[string][]byte)
		return err
	}
	return nil
}

func (kc *kychKeychain) decryptDBKey(master []byte) ([]byte, error) {
	start := kc.blobBaseAddr + int(kc.dbBlob.startCryptoBlob)
	end := kc.blobBaseAddr + int(kc.dbBlob.totalLength)
	if start < 0 || end > len(kc.buf) || start >= end {
		return nil, fmt.Errorf("db blob cipher bounds invalid")
	}
	plain, err := kych3DESDecrypt(master, kc.dbBlob.iv, kc.buf[start:end])
	if err != nil {
		return nil, err
	}
	if len(plain) < kychMasterKeyLen {
		return nil, fmt.Errorf("db key too short")
	}
	return append([]byte{}, plain[:kychMasterKeyLen]...), nil
}

func (kc *kychKeychain) generateKeyList() error {
	symTable, ok := kc.tables[kychTableSymmetricKey]
	if !ok {
		return fmt.Errorf("no symmetric key table")
	}
	schema := kc.schema.forTable(kychTableSymmetricKey)
	if schema == nil {
		return fmt.Errorf("no schema for SymmetricKey table")
	}

	for _, recOffset := range symTable.recordOffsets {
		absOffset := symTable.baseOffset + int(recOffset)
		rec, err := parseKychRecord(kc.buf, absOffset, schema)
		if err != nil {
			continue
		}
		index, ciphertext, iv, err := kychExtractKeyBlob(rec)
		if err != nil {
			continue
		}
		key, err := kychUnwrapSymmetricKey(ciphertext, iv, kc.dbKey)
		if err != nil || len(key) == 0 {
			continue
		}
		kc.keyList[string(index)] = key
	}
	if len(kc.keyList) == 0 {
		return fmt.Errorf("no symmetric keys recovered (wrong password?)")
	}
	return nil
}

// kychExtractKeyBlob extracts the encrypted key material and lookup index
// from a SymmetricKey record's raw payload.
func kychExtractKeyBlob(rec *kychRecord) (index, ciphertext, iv []byte, err error) {
	data := rec.rawPayload
	if len(data) < kychKeyBlobLen {
		return nil, nil, nil, fmt.Errorf("keyblob structure incomplete")
	}
	blob, err := parseKychKeyBlob(data[:kychKeyBlobLen])
	if err != nil {
		return nil, nil, nil, err
	}
	if blob.magic != kychKeyBlobMagic {
		return nil, nil, nil, fmt.Errorf("unexpected keyblob magic: 0x%08x", blob.magic)
	}

	ssgpOffset := int(blob.totalLength) + kychSSGPMagicOff
	if ssgpOffset+4 > len(data) {
		return nil, nil, nil, fmt.Errorf("ssgp check exceeds record")
	}
	if string(data[ssgpOffset:ssgpOffset+4]) != kychSecureStorage {
		return nil, nil, nil, fmt.Errorf("keyblob not part of secure storage group")
	}

	cipherStart := int(blob.startCryptoBlob)
	cipherEnd := int(blob.totalLength)
	if cipherEnd > len(data) || cipherStart >= cipherEnd {
		return nil, nil, nil, fmt.Errorf("invalid cipher bounds")
	}
	ciphertext = append([]byte{}, data[cipherStart:cipherEnd]...)

	indexStart := ssgpOffset
	indexEnd := indexStart + 20
	if indexEnd > len(data) {
		return nil, nil, nil, fmt.Errorf("key index exceeds record length")
	}
	index = append([]byte{}, data[indexStart:indexEnd]...)
	iv = append([]byte{}, blob.iv...)
	return index, ciphertext, iv, nil
}

// iterateRecords parses every record in a table, silently skipping any that
// fail to parse (matches the reference library's behavior of tolerating a
// few malformed records rather than aborting the whole extraction).
func (kc *kychKeychain) iterateRecords(tableID uint32) []*kychRecord {
	table, ok := kc.tables[tableID]
	if !ok {
		return nil
	}
	schema := kc.schema.forTable(tableID)
	if schema == nil {
		return nil
	}
	var records []*kychRecord
	for _, recOffset := range table.recordOffsets {
		absOffset := table.baseOffset + int(recOffset)
		rec, err := parseKychRecord(kc.buf, absOffset, schema)
		if err != nil {
			continue
		}
		records = append(records, rec)
	}
	return records
}

// decryptPasswordBlob decrypts the SSGP blob area of a GenericPassword or
// InternetPassword record. Returns (nil, nil) for a record with no stored
// password (that's a valid, non-error state, not a decryption failure).
func (kc *kychKeychain) decryptPasswordBlob(rec *kychRecord) ([]byte, error) {
	if len(rec.blobData) < kychSSGPHeaderLen {
		return nil, fmt.Errorf("blob too small: %d < %d", len(rec.blobData), kychSSGPHeaderLen)
	}
	block, err := parseKychSSGP(rec.blobData)
	if err != nil {
		return nil, err
	}
	if string(block.magic) != kychSecureStorage {
		return nil, fmt.Errorf("invalid SSGP magic: %q", block.magic)
	}
	if len(block.encryptedPassword) == 0 {
		return nil, nil
	}

	keyIndex := make([]byte, 0, len(block.magic)+len(block.label))
	keyIndex = append(keyIndex, block.magic...)
	keyIndex = append(keyIndex, block.label...)
	recordKey, ok := kc.keyList[string(keyIndex)]
	if !ok {
		return nil, fmt.Errorf("no matching key for SSGP label")
	}
	return kych3DESDecrypt(recordKey, block.iv, block.encryptedPassword)
}

// decryptPrivateKeyRecord unwraps a PrivateKey table record, returning its
// stored name (the first 12 bytes of the decrypted blob) and key data.
func (kc *kychKeychain) decryptPrivateKeyRecord(rec *kychRecord) (name string, keyData []byte, err error) {
	data := rec.rawPayload
	if len(data) < kychKeyBlobLen {
		return "", nil, fmt.Errorf("private key blob too small")
	}
	blob, err := parseKychKeyBlob(data[:kychKeyBlobLen])
	if err != nil {
		return "", nil, err
	}
	if blob.magic != kychKeyBlobMagic {
		return "", nil, fmt.Errorf("unexpected keyblob magic: 0x%08x", blob.magic)
	}
	cipherStart := int(blob.startCryptoBlob)
	cipherEnd := int(blob.totalLength)
	if cipherEnd > len(data) || cipherStart >= cipherEnd {
		return "", nil, fmt.Errorf("invalid cipher bounds")
	}
	plain, err := kychUnwrapPrivateKey(data[cipherStart:cipherEnd], blob.iv, kc.dbKey)
	if err != nil {
		return "", nil, err
	}
	if len(plain) > kychPrivKeyNameLen {
		return string(plain[:kychPrivKeyNameLen]), plain[kychPrivKeyNameLen:], nil
	}
	return "", plain, nil
}

// DecryptKeychain fully decrypts the user's login keychain
// (~/Library/Keychains/login.keychain-db, the legacy "kych" binary format
// keychains.go deliberately does NOT parse -- see that file's doc comment)
// using the account's macOS login password.
//
// The parser (keychain_kych_format.go) and crypto (keychain_kych_crypto.go)
// this depends on are a native port of the password -> PBKDF2 master key ->
// per-record key -> 3DES-CBC unwrap chain documented and implemented by
// github.com/moond4rk/keychainbreaker (Apache-2.0) -- this tool no longer
// depends on that module, but the byte offsets and cryptographic constants
// originate from it.
//
// Unlike every other keychain_* artifact type this tool produces (metadata
// only, secrets never read), these artifacts carry the actual decrypted
// plaintext. This is deliberately NOT wired into ParseAll/the normal
// collection flow -- it needs a password this tool never otherwise captures
// (see cmd/triagectl-gui/auth_darwin.c's own doc comment: granting root via
// AuthorizationExecuteWithPrivileges never returns the account password to
// the calling process, so there is no password sitting around to reuse
// here), so it's called only when the operator explicitly opts in and types
// it in for this specific purpose.
//
// System.keychain is deliberately not attempted here: unlike login.keychain-db,
// it isn't unlocked with the account's login password in the well-documented
// way, and guessing at that would risk exactly the kind of unverified
// assumption this project avoids.
//
// Known limitation (inherited from the reference implementation, not fixed
// by this port): macOS 26.4+ re-keys login.keychain-db to DBBlob v2, which
// cannot be derived from the password alone -- unlock() returns an error
// naming the exact blob version in that case.
func DecryptKeychain(filesDir, username, password, hostname string) []models.Artifact {
	var artifacts []models.Artifact
	if username == "" {
		return artifacts
	}
	path := userPath(filesDir, username, "Library", "Keychains", "login.keychain-db")

	kc, err := openKychFile(path)
	if err != nil {
		return append(artifacts, keychainDecryptSummary(hostname, path, false, 0, 0, 0, 0, "open: "+err.Error()))
	}

	if err := kc.unlock(password); err != nil {
		return append(artifacts, keychainDecryptSummary(hostname, path, false, 0, 0, 0, 0, "unlock: "+err.Error()))
	}

	genericCount := 0
	for _, rec := range kc.iterateRecords(kychTableGenericPassword) {
		pw, _ := kc.decryptPasswordBlob(rec)
		plain := ""
		if pw != nil {
			plain = string(pw)
		}
		created := rec.timeAttr(kychAttrCreated)
		modified := rec.timeAttr(kychAttrModified)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "keychain_decrypt",
			ArtifactType: "keychain_decrypted_generic_password",
			Hostname:     hostname,
			EventTime:    ptrTime(created),
			Data: map[string]interface{}{
				"service":     rec.stringAttr(kychAttrServiceName),
				"account":     rec.stringAttr(kychAttrAccountName),
				"password":    plain,
				"description": rec.stringAttr(kychAttrDescription),
				"comment":     rec.stringAttr(kychAttrComment),
				"created":     created.Format(time.RFC3339),
				"modified":    modified.Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		genericCount++
	}

	internetCount := 0
	for _, rec := range kc.iterateRecords(kychTableInternetPassword) {
		pw, _ := kc.decryptPasswordBlob(rec)
		plain := ""
		if pw != nil {
			plain = string(pw)
		}
		created := rec.timeAttr(kychAttrCreated)
		modified := rec.timeAttr(kychAttrModified)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "keychain_decrypt",
			ArtifactType: "keychain_decrypted_internet_password",
			Hostname:     hostname,
			EventTime:    ptrTime(created),
			Data: map[string]interface{}{
				"server":      rec.stringAttr(kychAttrServer),
				"account":     rec.stringAttr(kychAttrAccountName),
				"password":    plain,
				"protocol":    rec.fourCharAttr(kychAttrProtocol),
				"port":        rec.uint32Attr(kychAttrPort),
				"path":        rec.stringAttr(kychAttrPath),
				"description": rec.stringAttr(kychAttrDescription),
				"created":     created.Format(time.RFC3339),
				"modified":    modified.Format(time.RFC3339),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		internetCount++
	}

	keyCount := 0
	for _, rec := range kc.iterateRecords(kychTablePrivateKey) {
		name, keyData, err := kc.decryptPrivateKeyRecord(rec)
		if err != nil {
			continue
		}
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "keychain_decrypt",
			ArtifactType: "keychain_decrypted_private_key",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"name":       name,
				"label":      rec.stringAttr(kychAttrLabel),
				"print_name": rec.stringAttr(kychAttrPrintName),
				"key_class":  rec.uint32Attr(kychAttrKeyClass),
				"key_type":   rec.uint32Attr(kychAttrKeyType),
				"key_size":   rec.uint32Attr(kychAttrKeySizeInBits),
				"data_hex":   hex.EncodeToString(keyData),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		keyCount++
	}

	certCount := 0
	for _, rec := range kc.iterateRecords(kychTableX509Certificate) {
		data := append([]byte(nil), rec.blobData...)
		subject := rec.blobAttr(kychAttrSubject)
		issuer := rec.blobAttr(kychAttrIssuer)
		serial := rec.blobAttr(kychAttrSerial)
		artifacts = append(artifacts, models.Artifact{
			Timestamp:    time.Now(),
			CollectorID:  "keychain_decrypt",
			ArtifactType: "keychain_decrypted_certificate",
			Hostname:     hostname,
			Data: map[string]interface{}{
				"print_name":  rec.stringAttr(kychAttrCertLabel),
				"subject_hex": hex.EncodeToString(subject),
				"issuer_hex":  hex.EncodeToString(issuer),
				"serial_hex":  hex.EncodeToString(serial),
				"data_hex":    hex.EncodeToString(data),
			},
			Metadata: models.ArtifactMetadata{Success: true, SourcePath: path, CollectedAt: nowStr()},
		})
		certCount++
	}

	return append(artifacts, keychainDecryptSummary(hostname, path, true, genericCount, internetCount, keyCount, certCount, ""))
}

// keychainDecryptSummary is always emitted, including on failure (wrong
// password, missing file) -- so that's distinguishable from "operator never
// ran this step at all" instead of both looking like a silent absence of
// keychain_decrypted_* rows.
func keychainDecryptSummary(hostname, path string, unlocked bool, generic, internet, keys, certs int, errStr string) models.Artifact {
	return models.Artifact{
		Timestamp:    time.Now(),
		CollectorID:  "keychain_decrypt",
		ArtifactType: "keychain_decrypt_summary",
		Hostname:     hostname,
		Data: map[string]interface{}{
			"unlocked":           unlocked,
			"generic_passwords":  generic,
			"internet_passwords": internet,
			"private_keys":       keys,
			"certificates":       certs,
			"error":              errStr,
		},
		Metadata: models.ArtifactMetadata{Success: unlocked, SourcePath: path, CollectedAt: nowStr()},
	}
}
