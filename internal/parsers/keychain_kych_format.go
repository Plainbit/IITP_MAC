package parsers

// Native parser for Apple's legacy "kych" keychain binary format
// (~/Library/Keychains/login.keychain-db and /Library/Keychains/System.keychain).
//
// Ported from the structure and byte offsets documented and implemented by
// github.com/moond4rk/keychainbreaker (Apache-2.0) -- specifically its
// rfcs/001-keychain-encryption.md design doc and parse.go/schema.go source,
// reimplemented here natively (no dependency on that module) so the
// project owns the algorithm instead of importing it as a black box.
// See keychain_kych_crypto.go for the corresponding decryption half.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

const (
	kychHeaderSize     = 20
	kychSchemaHeadSize = 8
	kychTableHeaderLen = 28
	kychDBBlobSize     = 92
	kychKeyBlobLen     = 24
	kychSSGPHeaderLen  = 28
	kychAtomSize       = 4

	kychSignature      = "kych"
	kychSecureStorage  = "ssgp"
	kychKeyBlobMagic   = 0xFADE0711
	kychSSGPMagicOff   = 8  // offset from keyblob.totalLength to the "ssgp" magic that follows it
	kychPrivKeyNameLen = 12 // first N bytes of a decrypted private-key blob are its name

	// metadataOffsetAdjustment is the fixed offset from the Metadata table's
	// base address to the DBBlob structure within the keychain file.
	kychMetadataOffsetAdjustment = 0x38
)

// Table IDs (Apple CSSM relation IDs).
const (
	kychTableSchemaInfo       uint32 = 0x00000000
	kychTableSchemaAttributes uint32 = 0x00000002
	kychTablePrivateKey       uint32 = 0x00000010
	kychTableSymmetricKey     uint32 = 0x00000011
	kychTableGenericPassword  uint32 = 0x80000000
	kychTableInternetPassword uint32 = 0x80000001
	kychTableX509Certificate  uint32 = 0x80001000
	kychTableMetadata         uint32 = 0x80008000
)

// DBBlob versions. v1 (0x100) derives the master key from the password via
// PBKDF2 and is decryptable offline. v2 (0x200, macOS 26.4+) cannot be
// decrypted offline from the keychain file and password alone.
const (
	kychBlobVersionV1 uint32 = 0x00000100
	kychBlobVersionV2 uint32 = 0x00000200
)

// Attribute FourCC / name constants used by record extraction.
const (
	kychAttrServiceName    = "svce"
	kychAttrAccountName    = "acct"
	kychAttrDescription    = "desc"
	kychAttrComment        = "icmt"
	kychAttrCreator        = "crtr"
	kychAttrType           = "type"
	kychAttrPrintName      = "PrintName"
	kychAttrAlias          = "Alias"
	kychAttrCreated        = "cdat"
	kychAttrModified       = "mdat"
	kychAttrServer         = "srvr"
	kychAttrSecurityDomain = "sdmn"
	kychAttrProtocol       = "ptcl"
	kychAttrAuthType       = "atyp"
	kychAttrPort           = "port"
	kychAttrPath           = "path"
	kychAttrLabel          = "Label"
	kychAttrKeyClass       = "KeyClass"
	kychAttrKeyType        = "KeyType"
	kychAttrKeySizeInBits  = "KeySizeInBits"
	kychAttrCertType       = "ctyp"
	kychAttrCertEncoding   = "cenc"
	kychAttrCertLabel      = "labl" // certificate table uses the FourCC, not "PrintName"
	kychAttrSubject        = "subj"
	kychAttrIssuer         = "issu"
	kychAttrSerial         = "snbr"
)

// Attribute format IDs (only the ones this parser needs to read).
const (
	kychAttrFormatUInt32 = 2
)

// kychHeader is the 20-byte ApplDBHeader at the start of the file.
type kychHeader struct {
	signature [4]byte
	schemaOff uint32
}

func parseKychHeader(buf []byte) (kychHeader, error) {
	if len(buf) < kychHeaderSize {
		return kychHeader{}, fmt.Errorf("file too small for header")
	}
	var h kychHeader
	copy(h.signature[:], buf[:4])
	h.schemaOff = binary.BigEndian.Uint32(buf[12:16])
	return h, nil
}

// parseKychSchema reads the ApplDBSchema table-offset list at the given offset.
func parseKychSchema(buf []byte, offset uint32) ([]uint32, error) {
	start := int(offset)
	if start+kychSchemaHeadSize > len(buf) {
		return nil, fmt.Errorf("schema offset exceeds file size")
	}
	tableCount := binary.BigEndian.Uint32(buf[start+4 : start+8])
	base := kychHeaderSize + kychSchemaHeadSize
	offsets := make([]uint32, tableCount)
	for i := 0; i < int(tableCount); i++ {
		pos := base + i*kychAtomSize
		if pos+kychAtomSize > len(buf) {
			return nil, fmt.Errorf("table list exceeds file size")
		}
		offsets[i] = binary.BigEndian.Uint32(buf[pos : pos+kychAtomSize])
	}
	return offsets, nil
}

// kychTableInfo holds a parsed TableHeader and its record offsets.
type kychTableInfo struct {
	tableID       uint32
	recordOffsets []uint32
	baseOffset    int // absolute offset of this table in the buffer
}

func parseKychTable(buf []byte, offset int) (kychTableInfo, error) {
	if offset+kychTableHeaderLen > len(buf) {
		return kychTableInfo{}, fmt.Errorf("table header exceeds file size")
	}
	data := buf[offset : offset+kychTableHeaderLen]
	t := kychTableInfo{
		tableID:    binary.BigEndian.Uint32(data[4:8]),
		baseOffset: offset,
	}
	recordCount := binary.BigEndian.Uint32(data[8:12])
	recBase := offset + kychTableHeaderLen
	for i := 0; i < int(recordCount); i++ {
		pos := recBase + i*kychAtomSize
		if pos+kychAtomSize > len(buf) {
			break
		}
		v := binary.BigEndian.Uint32(buf[pos : pos+kychAtomSize])
		// offset==0 is an empty slot; a valid record offset is 4-byte aligned.
		if v != 0 && v%4 == 0 {
			t.recordOffsets = append(t.recordOffsets, v)
		}
	}
	return t, nil
}

// kychDBBlob is the 92-byte database encryption blob from the Metadata table.
type kychDBBlob struct {
	blobVersion     uint32
	startCryptoBlob uint32
	totalLength     uint32
	salt            []byte // 20 bytes, @44
	iv              []byte // 8 bytes, @64
}

func parseKychDBBlob(buf []byte) (kychDBBlob, error) {
	if len(buf) < kychDBBlobSize {
		return kychDBBlob{}, fmt.Errorf("db blob buffer too small")
	}
	return kychDBBlob{
		blobVersion:     binary.BigEndian.Uint32(buf[4:8]),
		startCryptoBlob: binary.BigEndian.Uint32(buf[8:12]),
		totalLength:     binary.BigEndian.Uint32(buf[12:16]),
		salt:            append([]byte{}, buf[44:64]...),
		iv:              append([]byte{}, buf[64:72]...),
	}, nil
}

// kychSSGPBlock is a Secure Storage Group Password structure (the blob area
// of a GenericPassword/InternetPassword record).
type kychSSGPBlock struct {
	magic             []byte // 4 bytes
	label             []byte // 16 bytes
	iv                []byte // 8 bytes
	encryptedPassword []byte
}

func parseKychSSGP(buf []byte) (*kychSSGPBlock, error) {
	if len(buf) < kychSSGPHeaderLen {
		return nil, fmt.Errorf("ssgp buffer too small")
	}
	return &kychSSGPBlock{
		magic:             append([]byte{}, buf[0:4]...),
		label:             append([]byte{}, buf[4:20]...),
		iv:                append([]byte{}, buf[20:28]...),
		encryptedPassword: append([]byte{}, buf[28:]...),
	}, nil
}

// kychKeyBlobInfo holds parsed KeyBlob data (from a SymmetricKey or
// PrivateKey record).
type kychKeyBlobInfo struct {
	magic           uint32
	startCryptoBlob uint32
	totalLength     uint32
	iv              []byte // 8 bytes
}

func parseKychKeyBlob(buf []byte) (kychKeyBlobInfo, error) {
	if len(buf) < kychKeyBlobLen {
		return kychKeyBlobInfo{}, fmt.Errorf("key blob buffer too small")
	}
	return kychKeyBlobInfo{
		magic:           binary.BigEndian.Uint32(buf[0:4]),
		startCryptoBlob: binary.BigEndian.Uint32(buf[8:12]),
		totalLength:     binary.BigEndian.Uint32(buf[12:16]),
		iv:              append([]byte{}, buf[16:24]...),
	}, nil
}

// kychAttrDef describes a single attribute in a table schema.
type kychAttrDef struct {
	name   string
	format uint32
}

// kychTableSchema describes the attributes for a specific table type, with
// an offset convention where a stored value of 0 means "attribute absent"
// and a non-zero value is 1-based (actual offset = stored - 1).
type kychTableSchema struct {
	attrs    []kychAttrDef
	indexMap map[string]int
}

func (ts *kychTableSchema) attrIndex(name string) int {
	if ts.indexMap == nil {
		ts.indexMap = make(map[string]int, len(ts.attrs))
		for i, a := range ts.attrs {
			ts.indexMap[a.name] = i
		}
	}
	idx, ok := ts.indexMap[name]
	if !ok {
		return -1
	}
	return idx
}

// kychDBSchema holds the discovered schema for every table in the file.
type kychDBSchema struct {
	tables map[uint32]*kychTableSchema
}

func (ds *kychDBSchema) forTable(tableID uint32) *kychTableSchema {
	if ds == nil {
		return nil
	}
	return ds.tables[tableID]
}

// Bootstrap schemas for SchemaInfo and SchemaAttributes: these two tables
// must be parsed with hardcoded schemas because they are what's used to
// discover the schemas of every other table.
var kychSchemaInfoBootstrap = &kychTableSchema{
	attrs: []kychAttrDef{
		{name: "RelationID", format: kychAttrFormatUInt32},
		{name: "AttributeNameFormat", format: kychAttrFormatUInt32},
		{name: "AttributeID", format: kychAttrFormatUInt32},
		{name: "AttributeNameID", format: kychAttrFormatUInt32},
	},
}

var kychSchemaAttributesBootstrap = &kychTableSchema{
	attrs: []kychAttrDef{
		{name: "RelationID", format: kychAttrFormatUInt32},
		{name: "AttributeID", format: kychAttrFormatUInt32},
		{name: "AttributeNameFormat", format: kychAttrFormatUInt32},
		{name: "AttributeNameID", format: kychAttrFormatUInt32},
		{name: "AttributeFormat", format: kychAttrFormatUInt32},
	},
}

// buildKychSchema reads SchemaAttributes records to discover the attribute
// list (name + format) for every other table in the file.
func buildKychSchema(buf []byte, tables map[uint32]*kychTableInfo) (*kychDBSchema, error) {
	ds := &kychDBSchema{
		tables: map[uint32]*kychTableSchema{
			kychTableSchemaInfo:       kychSchemaInfoBootstrap,
			kychTableSchemaAttributes: kychSchemaAttributesBootstrap,
		},
	}

	saTable, ok := tables[kychTableSchemaAttributes]
	if !ok {
		return nil, fmt.Errorf("SchemaAttributes table (0x%08X) not found", kychTableSchemaAttributes)
	}

	attrsByTable := make(map[uint32][]kychAttrDef)
	for _, recOffset := range saTable.recordOffsets {
		absOffset := saTable.baseOffset + int(recOffset)
		rec, err := parseKychRecord(buf, absOffset, kychSchemaAttributesBootstrap)
		if err != nil {
			continue
		}
		relationID := rec.uint32Attr("RelationID")
		if relationID == 0 {
			continue
		}
		attrFormat := rec.uint32Attr("AttributeFormat")

		// AttributeID is typically a 4-char code (e.g. 0x73766365 = "svce").
		attrID := rec.uint32Attr("AttributeID")
		name := kychUint32ToFourCC(attrID)
		if !kychIsPrintableFourCC(name) {
			name = rec.stringAttr("AttributeNameID")
		}
		if name == "" || name == "\x00\x00\x00\x00" {
			name = fmt.Sprintf("attr_0x%08x", attrID)
		}

		attrsByTable[relationID] = append(attrsByTable[relationID], kychAttrDef{name: name, format: attrFormat})
	}

	for tableID, attrs := range attrsByTable {
		ds.tables[tableID] = &kychTableSchema{attrs: attrs}
	}
	return ds, nil
}

func kychUint32ToFourCC(v uint32) string {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return string(b)
}

func kychIsPrintableFourCC(s string) bool {
	if len(s) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		if s[i] < 0x20 || s[i] > 0x7E {
			return false
		}
	}
	return true
}

// kychRecord is a parsed keychain record with dynamic, schema-driven
// attribute access.
type kychRecord struct {
	buf         []byte   // full record bytes
	blobData    []byte   // blob area (BlobSize bytes after the fixed header)
	rawPayload  []byte   // everything after the fixed header (blob + attribute data)
	attrOffsets []uint32 // per-attribute offsets, in schema.attrs order
	schema      *kychTableSchema
}

// kychRecordFixedFields is the count of fixed uint32 fields before the
// per-attribute offset array in a record: RecSize, RecNumber, unk1, unk2,
// BlobSize, Reserved.
const kychRecordFixedFields = 6

func parseKychRecord(buf []byte, offset int, schema *kychTableSchema) (*kychRecord, error) {
	if offset+kychAtomSize > len(buf) {
		return nil, fmt.Errorf("record offset exceeds buffer")
	}
	recSize := int(binary.BigEndian.Uint32(buf[offset : offset+kychAtomSize]))
	if recSize == 0 || offset+recSize > len(buf) {
		return nil, fmt.Errorf("invalid record size")
	}
	recBuf := buf[offset : offset+recSize]

	attrCount := len(schema.attrs)
	headerLen := (kychRecordFixedFields + attrCount) * kychAtomSize
	if len(recBuf) < headerLen {
		return nil, fmt.Errorf("record too small for header: need %d, got %d", headerLen, len(recBuf))
	}

	blobSize := int(binary.BigEndian.Uint32(recBuf[16:20]))

	attrOffsets := make([]uint32, attrCount)
	for i := 0; i < attrCount; i++ {
		pos := (kychRecordFixedFields + i) * kychAtomSize
		attrOffsets[i] = binary.BigEndian.Uint32(recBuf[pos : pos+kychAtomSize])
	}

	var blobData []byte
	if blobSize > 0 && headerLen+blobSize <= len(recBuf) {
		blobData = recBuf[headerLen : headerLen+blobSize]
	}

	return &kychRecord{
		buf:         recBuf,
		blobData:    blobData,
		rawPayload:  recBuf[headerLen:],
		attrOffsets: attrOffsets,
		schema:      schema,
	}, nil
}

// attrOffset resolves the 0-based byte offset for a named attribute, or -1
// if it is not present in this record (stored offset 0 means "empty";
// otherwise the stored value is 1-based).
func (r *kychRecord) attrOffset(name string) int {
	idx := r.schema.attrIndex(name)
	if idx < 0 || idx >= len(r.attrOffsets) {
		return -1
	}
	off := r.attrOffsets[idx]
	if off == 0 {
		return -1
	}
	return int(off - 1)
}

func (r *kychRecord) stringAttr(name string) string {
	pos := r.attrOffset(name)
	if pos < 0 || pos+4 > len(r.buf) {
		return ""
	}
	length := int(binary.BigEndian.Uint32(r.buf[pos : pos+4]))
	start := pos + 4
	if start+length > len(r.buf) {
		return ""
	}
	return string(bytes.TrimRight(r.buf[start:start+length], "\x00"))
}

func (r *kychRecord) uint32Attr(name string) uint32 {
	pos := r.attrOffset(name)
	if pos < 0 || pos+4 > len(r.buf) {
		return 0
	}
	return binary.BigEndian.Uint32(r.buf[pos : pos+4])
}

func (r *kychRecord) timeAttr(name string) time.Time {
	pos := r.attrOffset(name)
	if pos < 0 || pos+16 > len(r.buf) {
		return time.Time{}
	}
	raw := bytes.TrimRight(r.buf[pos:pos+16], "\x00")
	if len(raw) == 0 {
		return time.Time{}
	}
	parsed, err := time.Parse("20060102150405Z", string(raw))
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func (r *kychRecord) blobAttr(name string) []byte {
	pos := r.attrOffset(name)
	if pos < 0 || pos+4 > len(r.buf) {
		return nil
	}
	length := int(binary.BigEndian.Uint32(r.buf[pos : pos+4]))
	start := pos + 4
	if length == 0 || start+length > len(r.buf) {
		return nil
	}
	return append([]byte{}, r.buf[start:start+length]...)
}

func (r *kychRecord) fourCharAttr(name string) string {
	pos := r.attrOffset(name)
	if pos < 0 || pos+4 > len(r.buf) {
		return ""
	}
	return strings.TrimRight(string(r.buf[pos:pos+4]), "\x00")
}
