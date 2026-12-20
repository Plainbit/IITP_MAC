package parsers

// 3DES/PBKDF2 primitives for the "kych" keychain format's key hierarchy:
// password --PBKDF2-HMAC-SHA1--> master key --3DES-CBC--> DB key
// --RFC 3217 CMS-style two-stage unwrap--> per-record key --3DES-CBC--> plaintext.
//
// Ported from github.com/moond4rk/keychainbreaker (Apache-2.0), specifically
// its decrypt.go and rfcs/001-keychain-encryption.md, reimplemented natively
// here. Constants (block size, key length, iteration count, the fixed CMS
// IV) are exact values from that source, not guesses -- see keychain_kych_format.go's
// doc comment.

import (
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/sha1"
	"errors"
	"fmt"
	"hash"
)

const (
	kych3DESBlockSize = 8
	kychMasterKeyLen  = 24
	kychPBKDF2Iter    = 1000
)

// kychMagicCMSIV is the fixed IV Apple's CMS-style key wrapping (a variant
// of RFC 3217) always uses for the first unwrap stage, regardless of
// keychain -- source: Security/AppleCSP/AppleCSP/wrapKeyCms.cpp.
var kychMagicCMSIV = []byte{0x4a, 0xdd, 0xa2, 0x2c, 0x79, 0xe8, 0x21, 0x05}

// kych3DESDecrypt decrypts ciphertext with 3DES-CBC and strips + validates
// PKCS#7 padding. Padding validation doubles as the password/key-correctness
// check throughout the unlock flow: wrong key -> garbage padding -> error.
func kych3DESDecrypt(key, iv, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("ciphertext is empty")
	}
	if len(data)%kych3DESBlockSize != 0 {
		return nil, errors.New("ciphertext not aligned to block size")
	}
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != kych3DESBlockSize {
		return nil, errors.New("invalid IV length")
	}
	plain := make([]byte, len(data))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, data)

	pad := int(plain[len(plain)-1])
	if pad == 0 || pad > kych3DESBlockSize {
		return nil, fmt.Errorf("invalid padding value %d", pad)
	}
	for _, b := range plain[len(plain)-pad:] {
		if int(b) != pad {
			return nil, fmt.Errorf("padding verification failed")
		}
	}
	return plain[:len(plain)-pad], nil
}

// kychUnwrapSymmetricKey performs the two-stage CMS-style key unwrap for a
// SymmetricKey table record:
//  1. decrypt with dbKey + the fixed magic CMS IV
//  2. reverse the first 32 bytes of the result
//  3. decrypt that with dbKey + the record's own IV
//
// The final plaintext is [4-byte header][24-byte key]; only the key is
// returned.
func kychUnwrapSymmetricKey(encryptedBlob, iv, dbKey []byte) ([]byte, error) {
	plain, err := kych3DESDecrypt(dbKey, kychMagicCMSIV, encryptedBlob)
	if err != nil {
		return nil, fmt.Errorf("key unwrap stage 1: %w", err)
	}
	if len(plain) < 32 {
		return nil, errors.New("decrypted blob too short for key unwrap")
	}
	rev := make([]byte, 32)
	for i := 0; i < 32; i++ {
		rev[i] = plain[31-i]
	}
	finalPlain, err := kych3DESDecrypt(dbKey, iv, rev)
	if err != nil {
		return nil, fmt.Errorf("key unwrap stage 2: %w", err)
	}
	if len(finalPlain) < 4 {
		return nil, errors.New("unwrapped key too short")
	}
	key := finalPlain[4:]
	if len(key) != kychMasterKeyLen {
		return nil, fmt.Errorf("invalid unwrapped key length: got %d, want %d", len(key), kychMasterKeyLen)
	}
	return append([]byte{}, key...), nil
}

// kychUnwrapPrivateKey is the same two-stage unwrap as kychUnwrapSymmetricKey,
// except it reverses ALL of the stage-1 plaintext (not just the first 32
// bytes), since private keys are larger than a 24-byte symmetric key.
func kychUnwrapPrivateKey(encryptedBlob, iv, dbKey []byte) ([]byte, error) {
	plain, err := kych3DESDecrypt(dbKey, kychMagicCMSIV, encryptedBlob)
	if err != nil {
		return nil, fmt.Errorf("private key unwrap stage 1: %w", err)
	}
	rev := make([]byte, len(plain))
	for i := range plain {
		rev[i] = plain[len(plain)-1-i]
	}
	finalPlain, err := kych3DESDecrypt(dbKey, iv, rev)
	if err != nil {
		return nil, fmt.Errorf("private key unwrap stage 2: %w", err)
	}
	return finalPlain, nil
}

// kychDeriveMasterKey derives the 24-byte master key from the account
// password via PBKDF2-HMAC-SHA1, using the salt stored in the keychain's
// DBBlob. Only valid for DBBlob version v1 (0x100).
func kychDeriveMasterKey(password string, salt []byte) []byte {
	return kychPBKDF2(([]byte)(password), salt, kychPBKDF2Iter, kychMasterKeyLen, sha1.New)
}

// kychPBKDF2 is a standalone PBKDF2-HMAC implementation (RFC 8018), kept
// in-repo instead of pulling in golang.org/x/crypto/pbkdf2 for one function.
func kychPBKDF2(password, salt []byte, iter, keyLen int, h func() hash.Hash) []byte {
	prf := hmac.New(h, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen

	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		prf.Write(buf[:4])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)

		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = u[:0]
			u = prf.Sum(u)
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}
