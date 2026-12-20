package certinfo

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/xenos76/https-wrench/internal/view"
	"github.com/youmark/pkcs8"
)

// PrintCertInfo prints certificate information using the shared cert Doc in plain mode.
func PrintCertInfo(cert *x509.Certificate, depth int, w io.Writer) {
	var buf strings.Builder

	_ = view.Render(&buf, CertsDoc([]*x509.Certificate{cert}), view.Options{Plain: true})

	prefix := strings.Repeat("  ", depth)

	for line := range strings.SplitSeq(buf.String(), "\n") {
		if line == "" {
			fmt.Fprintln(w)
			continue
		}

		fmt.Fprintln(w, prefix+line)
	}
}

// Check if the PublicKey of a Certificate matches the PrivateKey.
// certMatchPrivateKey checks if the public key of a certificate matches the given private key.
func certMatchPrivateKey(cert *x509.Certificate, key crypto.PrivateKey) (bool, error) {
	if cert == nil || key == nil {
		return false, nil
	}

	pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false, ErrUnsupportedPublicKey
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return false, nil
	}

	return pub.Equal(signer.Public()), nil
}

// GetRootCertsFromFile reads a PEM bundle from a file and returns an x509 CertPool.
func GetRootCertsFromFile(caBundlePath string, fileReader Reader) (*x509.CertPool, error) {
	if caBundlePath == emptyString {
		return nil, &EmptyArgError{Name: "caBundlePath"}
	}

	if fileReader == nil {
		return nil, ErrNilReader
	}

	certsFromFile, err := fileReader.ReadFile(caBundlePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA bundle file: %w", err)
	}

	return GetRootCertsFromPEM(certsFromFile)
}

// GetRootCertsFromPEM builds an x509 CertPool from a PEM-encoded byte slice.
func GetRootCertsFromPEM(certsPEM []byte) (*x509.CertPool, error) {
	rootCAPool := x509.NewCertPool()
	if ok := rootCAPool.AppendCertsFromPEM(certsPEM); !ok {
		return nil, ErrCertPoolFromFile
	}

	return rootCAPool, nil
}

// GetRootCertsFromString parses a PEM bundle from a string and returns an x509 CertPool.
func GetRootCertsFromString(caBundleString string) (*x509.CertPool, error) {
	if caBundleString == emptyString {
		return nil, &EmptyArgError{Name: "caBundleString"}
	}

	pool, err := GetRootCertsFromPEM([]byte(caBundleString))
	if err != nil {
		return nil, ErrNoCertsInConfig
	}

	return pool, nil
}

// GetCertsFromBundle reads a PEM bundle from a file and returns a slice of x509 Certificates.
func GetCertsFromBundle(certBundlePath string, fileReader Reader) ([]*x509.Certificate, error) {
	if certBundlePath == emptyString {
		return nil, &EmptyArgError{Name: "certBundlePath"}
	}

	if fileReader == nil {
		return nil, ErrNilReader
	}

	certPEM, err := fileReader.ReadFile(certBundlePath)
	if err != nil {
		return nil, fmt.Errorf("error reading certificate file: %w", err)
	}

	return GetCertsFromPEM(certPEM, certBundlePath)
}

// GetCertsFromPEM parses CERTIFICATE PEM blocks from a byte slice.
// path is used only for NoCertsInFileError context when no certificates are found.
func GetCertsFromPEM(certPEM []byte, path string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate

	rest := certPEM

	for {
		var block *pem.Block

		block, rest = pem.Decode(rest)

		if block == nil {
			break
		}

		if block.Type != "CERTIFICATE" {
			continue
		}

		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("error parsing certificate: %w", err)
		}

		certs = append(certs, c)
	}

	if len(certs) == 0 {
		return nil, &NoCertsInFileError{Path: path}
	}

	return certs, nil
}

// IsPrivateKeyEncrypted checks if the given PEM key is encrypted.
// It returns true if encrypted, false otherwise, and an error if decoding fails.
func IsPrivateKeyEncrypted(key []byte) (bool, error) {
	keyBlock, _ := pem.Decode(key)
	if keyBlock == nil {
		return false, ErrPEMDecode
	}

	switch keyBlock.Type {
	case "ENCRYPTED PRIVATE KEY": // PKCS8 RSA, ED25519
		return true, nil
	case "EC PRIVATE KEY", "RSA PRIVATE KEY": // EC and PKCS1 RSA, encrypted or not
		_, hasDEK := keyBlock.Headers["DEK-Info"] // if encrypted, DEK-Info header exists
		return hasDEK, nil
	default:
		return false, &UnrecognizedKeyTypeError{Type: keyBlock.Type}
	}
}

// getPassphraseIfNeeded retrieves a passphrase from the environment or prompts the user if the key is encrypted.
//
//nolint:revive
func getPassphraseIfNeeded(isEncrypted bool, pwEnvKey string, pwReader Reader) ([]byte, error) {
	if !isEncrypted {
		return nil, nil
	}

	if pwReader == nil {
		return nil, ErrNilReader
	}

	pkeyEnvPw := os.Getenv(pwEnvKey)
	if pkeyEnvPw != "" {
		return []byte(pkeyEnvPw), nil
	}

	if noPrompt, ok := pwReader.(NoPasswordPromptReader); ok && noPrompt.NoPasswordPrompt() {
		pw, trErr := pwReader.ReadPassword(int(os.Stdin.Fd()))
		if trErr != nil {
			return nil, fmt.Errorf("error reading passphrase: %w", trErr)
		}

		return pw, nil
	}

	fmt.Print("Private key is encrypted, please enter passphrase: ")

	pw, trErr := pwReader.ReadPassword(int(os.Stdin.Fd()))

	fmt.Println()

	if trErr != nil {
		return nil, fmt.Errorf("error reading passphrase: %w", trErr)
	}

	return pw, nil
}

const mldsaSeedOnlyHint = "openssl pkey -provparam ml-dsa.output_formats=seed-only"

// ParsePrivateKey parses a PEM-encoded private key and returns it as a crypto.PrivateKey.
//
// Supported formats:
//
// - PKCS#8 ("BEGIN PRIVATE KEY" / "BEGIN ENCRYPTED PRIVATE KEY") — decrypted with github.com/youmark/pkcs8
//
// - PKCS#1 RSA ("BEGIN RSA PRIVATE KEY") — cleartext or PEM-encrypted (x509.DecryptPEMBlock)
//
// - EC private keys ("BEGIN EC PRIVATE KEY") — cleartext or certain PKCS#8-encrypted ECDSA keys
//
// If the PEM is encrypted the function will try to read the passphrase from the environment
// variable named by pwEnvKey; if that is empty it will prompt the user interactively.
//
// The function returns a descriptive error if the PEM cannot be decoded, decryption/parsing fails,
// or the key format is unsupported.
func ParsePrivateKey(keyPEM []byte, pwEnvKey string, pwReader Reader) (crypto.PrivateKey, error) {
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, ErrPEMDecode
	}

	isEncrypted, _ := IsPrivateKeyEncrypted(keyPEM)

	pass, err := getPassphraseIfNeeded(isEncrypted, pwEnvKey, pwReader)
	if err != nil {
		return nil, err
	}

	if keyBlock.Type == "ENCRYPTED PRIVATE KEY" {
		return parseEncryptedPKCS8PrivateKey(keyBlock.Bytes, pass)
	}

	if isEncrypted {
		decryptedDERBytes, err := x509.DecryptPEMBlock(keyBlock, pass)
		if err != nil {
			return nil, fmt.Errorf("PEM block decryption failed: %w", err)
		}

		keyBlock.Bytes = decryptedDERBytes
	}

	return parseUnencryptedPrivateKey(keyBlock)
}

// parseEncryptedPKCS8PrivateKey decrypts and parses an encrypted PKCS#8 private key.
func parseEncryptedPKCS8PrivateKey(der, pass []byte) (crypto.PrivateKey, error) {
	priv, err := pkcs8.ParsePKCS8PrivateKey(der, pass)
	if err != nil {
		if strings.Contains(err.Error(), "incorrect password") {
			return nil, &PrivateKeyParseError{
				Msg: fmt.Sprintf(
					"PKCS8 decryption failed: %s (for ML-DSA keys, ensure RFC 9881 seed-only format: %s)",
					err.Error(),
					mldsaSeedOnlyHint,
				),
				Err: err,
			}
		}

		return nil, fmt.Errorf("PKCS8 decryption failed: %w", err)
	}

	return priv, nil
}

// parseUnencryptedPrivateKey parses a cleartext PKCS#8, PKCS#1 RSA, or EC private key PEM block.
func parseUnencryptedPrivateKey(keyBlock *pem.Block) (crypto.PrivateKey, error) {
	pkcs8Key, pkcs8Err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if pkcs8Err == nil {
		return pkcs8Key, nil
	}

	if rsaKey, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
		return rsaKey, nil
	}

	if ecKey, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
		return ecKey, nil
	}

	if keyBlock.Type == "PRIVATE KEY" && strings.Contains(strings.ToLower(pkcs8Err.Error()), "ml-dsa") {
		return nil, &PrivateKeyParseError{
			Sentinel: ErrUnsupportedKey,
			Msg:      pkcs8Err.Error(),
			Err:      pkcs8Err,
		}
	}

	return nil, ErrUnsupportedKey
}

// GetKeyFromFile reads a private key from a file and parses it using ParsePrivateKey.
func GetKeyFromFile(
	keyFilePath string,
	keyPwEnvVar string,
	inputReader Reader,
) (crypto.PrivateKey, error) {
	if keyFilePath == emptyString {
		return nil, &EmptyArgError{Name: "keyFilePath"}
	}

	if inputReader == nil {
		return nil, ErrNilReader
	}

	keyPEM, err := inputReader.ReadFile(keyFilePath)
	if err != nil {
		return nil, fmt.Errorf("error reading private key file: %w", err)
	}

	key, err := ParsePrivateKey(
		keyPEM,
		keyPwEnvVar,
		inputReader,
	)
	if err != nil {
		return nil, err
	}

	return key, nil
}
