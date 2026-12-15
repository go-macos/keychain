//go:build !darwin

package keychain

// NewSecureEnclaveKey returns [ErrUnsupported]: there is no Secure Enclave.
func NewSecureEnclaveKey() (*SecureEnclaveKey, error) { return nil, ErrUnsupported }

// LoadSecureEnclaveKey returns [ErrUnsupported]: there is no Secure Enclave.
func LoadSecureEnclaveKey([]byte) (*SecureEnclaveKey, error) { return nil, ErrUnsupported }

// Sign returns [ErrUnsupported].
func (k *SecureEnclaveKey) Sign([]byte) ([]byte, error) { return nil, ErrUnsupported }

// Close does nothing.
func (k *SecureEnclaveKey) Close() {}
