package wecom

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	// WeCom uses 32-byte PKCS#7 padding per the Enterprise WeChat callback specification.
	pkcs7BlockSize = 32
	randomPrefixSz = 16
	msgLenFieldSz  = 4
)

// ComputeSignature computes the WeCom SHA-1 callback signature over
// sorted(token, timestamp, nonce, encrypt).
func ComputeSignature(token, timestamp, nonce, encrypt string) string {
	parts := []string{token, timestamp, nonce, encrypt}
	sort.Strings(parts)
	sum := sha1.Sum([]byte(strings.Join(parts, "")))
	return hex.EncodeToString(sum[:])
}

// VerifySignature validates a WeCom msg_signature in constant time.
func VerifySignature(token, timestamp, nonce, encrypt, expectedSig string) bool {
	if token == "" || expectedSig == "" {
		return false
	}
	actual := ComputeSignature(token, timestamp, nonce, encrypt)
	expected := strings.ToLower(strings.TrimSpace(expectedSig))
	if len(actual) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) == 1
}

// Cipher implements WeCom standard AES-256-CBC with 32-byte PKCS#7 padding.
type Cipher struct {
	corpID string
	aesKey []byte
}

// NewCipher builds a WeCom Cipher from the 43-character EncodingAESKey.
func NewCipher(corpID, encodingAESKey string) (*Cipher, error) {
	encodingAESKey = strings.TrimSpace(encodingAESKey)
	if len(encodingAESKey) != 43 {
		return nil, fmt.Errorf("wecom encoding aes key must be 43 characters, got %d", len(encodingAESKey))
	}
	key, err := base64.StdEncoding.DecodeString(encodingAESKey + "=")
	if err != nil {
		return nil, fmt.Errorf("decode wecom encoding aes key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("decoded wecom aes key must be 32 bytes, got %d", len(key))
	}
	return &Cipher{
		corpID: strings.TrimSpace(corpID),
		aesKey: key,
	}, nil
}

// Encrypt encodes plaintext into WeCom's base64 AES-256-CBC envelope:
// Base64(AES-256-CBC(random16 || bigEndianLen4 || plaintext || corpID || pkcs7_32)).
func (c *Cipher) Encrypt(plaintext []byte) (string, error) {
	prefix := make([]byte, randomPrefixSz)
	if _, err := rand.Read(prefix); err != nil {
		return "", fmt.Errorf("generate random prefix: %w", err)
	}
	return c.encryptWithPrefix(prefix, plaintext)
}

func (c *Cipher) encryptWithPrefix(prefix, plaintext []byte) (string, error) {
	if len(prefix) != randomPrefixSz {
		return "", fmt.Errorf("random prefix must be %d bytes", randomPrefixSz)
	}
	block, err := aes.NewCipher(c.aesKey)
	if err != nil {
		return "", err
	}

	corpBytes := []byte(c.corpID)
	raw := make([]byte, 0, randomPrefixSz+msgLenFieldSz+len(plaintext)+len(corpBytes)+pkcs7BlockSize)
	raw = append(raw, prefix...)
	lenBuf := make([]byte, msgLenFieldSz)
	binary.BigEndian.PutUint32(lenBuf, uint32(len(plaintext)))
	raw = append(raw, lenBuf...)
	raw = append(raw, plaintext...)
	raw = append(raw, corpBytes...)
	raw = pkcs7Pad(raw, pkcs7BlockSize)

	ciphertext := make([]byte, len(raw))
	iv := c.aesKey[:aes.BlockSize]
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, raw)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt decodes and verifies a base64 WeCom AES-256-CBC payload.
func (c *Cipher) Decrypt(b64Ciphertext string) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64Ciphertext))
	if err != nil {
		return nil, fmt.Errorf("base64 decode wecom ciphertext: %w", err)
	}
	if len(ciphertext) < aes.BlockSize || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("invalid wecom ciphertext block length")
	}

	block, err := aes.NewCipher(c.aesKey)
	if err != nil {
		return nil, err
	}

	plain := make([]byte, len(ciphertext))
	iv := c.aesKey[:aes.BlockSize]
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)

	unpadded, err := pkcs7Unpad(plain, pkcs7BlockSize)
	if err != nil {
		return nil, err
	}
	if len(unpadded) < randomPrefixSz+msgLenFieldSz {
		return nil, errors.New("decrypted wecom payload too short")
	}

	msgLen := int(binary.BigEndian.Uint32(unpadded[randomPrefixSz : randomPrefixSz+msgLenFieldSz]))
	msgStart := randomPrefixSz + msgLenFieldSz
	msgEnd := msgStart + msgLen
	if msgLen < 0 || msgEnd > len(unpadded) {
		return nil, errors.New("invalid wecom embedded message length")
	}

	receiveID := string(unpadded[msgEnd:])
	if c.corpID != "" && receiveID != c.corpID {
		return nil, fmt.Errorf("wecom corp_id mismatch: got %q", receiveID)
	}

	msg := make([]byte, msgLen)
	copy(msg, unpadded[msgStart:msgEnd])
	return msg, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	if padLen == 0 {
		padLen = blockSize
	}
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 {
		return nil, errors.New("empty padded payload")
	}
	padLen := int(data[len(data)-1])
	if padLen < 1 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid pkcs7 padding length")
	}
	for i := len(data) - padLen; i < len(data); i++ {
		if data[i] != byte(padLen) {
			return nil, errors.New("invalid pkcs7 padding byte")
		}
	}
	return data[:len(data)-padLen], nil
}
