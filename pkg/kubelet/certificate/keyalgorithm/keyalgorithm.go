/*
Copyright The Kubernetes Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package keyalgorithm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"fmt"

	kubeletconfig "k8s.io/kubernetes/pkg/kubelet/apis/config"
	"k8s.io/utils/ptr"
)

// KeyGeneratorFunc returns a GenerateKey function for the specified algorithm.
// If algorithm is nil, defaults to ECDSA P-384.
func KeyGeneratorFunc(algorithm *kubeletconfig.CertificateKeyAlgorithmType) func() (crypto.Signer, error) {
	return func() (crypto.Signer, error) {
		var algo kubeletconfig.CertificateKeyAlgorithmType
		if algorithm != nil {
			algo = *algorithm
		}
		switch algo {
		case kubeletconfig.CertificateKeyAlgorithmECDSAP256:
			return ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
		case "", kubeletconfig.CertificateKeyAlgorithmECDSAP384:
			return ecdsa.GenerateKey(elliptic.P384(), cryptorand.Reader)
		case kubeletconfig.CertificateKeyAlgorithmRSA2048:
			return rsa.GenerateKey(cryptorand.Reader, 2048)
		case kubeletconfig.CertificateKeyAlgorithmRSA3072:
			return rsa.GenerateKey(cryptorand.Reader, 3072)
		case kubeletconfig.CertificateKeyAlgorithmRSA4096:
			return rsa.GenerateKey(cryptorand.Reader, 4096)
		case kubeletconfig.CertificateKeyAlgorithmMLDSA44:
			return mldsa.GenerateKey(mldsa.MLDSA44())
		case kubeletconfig.CertificateKeyAlgorithmMLDSA65:
			return mldsa.GenerateKey(mldsa.MLDSA65())
		case kubeletconfig.CertificateKeyAlgorithmMLDSA87:
			return mldsa.GenerateKey(mldsa.MLDSA87())
		default:
			return nil, fmt.Errorf("unsupported key algorithm: %s", algo)
		}
	}
}

// Matches reports whether pub is a key of the specified algorithm.
// If algorithm is nil, it matches ECDSA P-384, like KeyGeneratorFunc.
func Matches(algorithm *kubeletconfig.CertificateKeyAlgorithmType, pub crypto.PublicKey) bool {
	var algo kubeletconfig.CertificateKeyAlgorithmType
	if algorithm != nil {
		algo = *algorithm
	}
	switch algo {
	case kubeletconfig.CertificateKeyAlgorithmECDSAP256:
		k, ok := pub.(*ecdsa.PublicKey)
		return ok && k.Curve == elliptic.P256()
	case "", kubeletconfig.CertificateKeyAlgorithmECDSAP384:
		k, ok := pub.(*ecdsa.PublicKey)
		return ok && k.Curve == elliptic.P384()
	case kubeletconfig.CertificateKeyAlgorithmRSA2048:
		k, ok := pub.(*rsa.PublicKey)
		return ok && k.N.BitLen() == 2048
	case kubeletconfig.CertificateKeyAlgorithmRSA3072:
		k, ok := pub.(*rsa.PublicKey)
		return ok && k.N.BitLen() == 3072
	case kubeletconfig.CertificateKeyAlgorithmRSA4096:
		k, ok := pub.(*rsa.PublicKey)
		return ok && k.N.BitLen() == 4096
	case kubeletconfig.CertificateKeyAlgorithmMLDSA44:
		k, ok := pub.(*mldsa.PublicKey)
		return ok && k.Parameters() == mldsa.MLDSA44()
	case kubeletconfig.CertificateKeyAlgorithmMLDSA65:
		k, ok := pub.(*mldsa.PublicKey)
		return ok && k.Parameters() == mldsa.MLDSA65()
	case kubeletconfig.CertificateKeyAlgorithmMLDSA87:
		k, ok := pub.(*mldsa.PublicKey)
		return ok && k.Parameters() == mldsa.MLDSA87()
	default:
		return false
	}
}

// ClientKeyAlgorithms resolves the client certificate key algorithm into the
// algorithm to request first and, for CertificateKeyAlgorithmPreferMLDSA87, the
// algorithm to request if the cluster refuses the first one. mldsaEnabled
// reports whether the CertificateSigningRequestMLDSA feature gate is enabled on
// the kubelet; while it is not, PreferMLDSA87 requests ECDSA P-384 directly.
// The fallback is nil for every other algorithm.
func ClientKeyAlgorithms(algorithm *kubeletconfig.CertificateKeyAlgorithmType, mldsaEnabled bool) (preferred, fallback *kubeletconfig.CertificateKeyAlgorithmType) {
	if algorithm == nil || *algorithm != kubeletconfig.CertificateKeyAlgorithmPreferMLDSA87 {
		return algorithm, nil
	}
	p384 := ptr.To(kubeletconfig.CertificateKeyAlgorithmDefault)
	if !mldsaEnabled {
		return p384, nil
	}
	return ptr.To(kubeletconfig.CertificateKeyAlgorithmMLDSA87), p384
}

// ClientKeyGeneratorFuncs returns key generators for the algorithms that
// ClientKeyAlgorithms resolves. The fallback is nil when there is none.
func ClientKeyGeneratorFuncs(algorithm *kubeletconfig.CertificateKeyAlgorithmType, mldsaEnabled bool) (generateKey, fallbackGenerateKey func() (crypto.Signer, error)) {
	preferred, fallback := ClientKeyAlgorithms(algorithm, mldsaEnabled)
	if fallback == nil {
		return KeyGeneratorFunc(preferred), nil
	}
	return KeyGeneratorFunc(preferred), KeyGeneratorFunc(fallback)
}

// IsMLDSA reports whether algorithm is an ML-DSA variant. TLS only defines the
// ML-DSA signature schemes for TLS 1.3.
func IsMLDSA(algorithm *kubeletconfig.CertificateKeyAlgorithmType) bool {
	if algorithm == nil {
		return false
	}
	switch *algorithm {
	case kubeletconfig.CertificateKeyAlgorithmMLDSA44,
		kubeletconfig.CertificateKeyAlgorithmMLDSA65,
		kubeletconfig.CertificateKeyAlgorithmMLDSA87:
		return true
	}
	return false
}
