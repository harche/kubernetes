/*
Copyright 2016 The Kubernetes Authors.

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

package bootstrap

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	utiltesting "k8s.io/client-go/util/testing"
	"k8s.io/ktesting"

	"github.com/google/go-cmp/cmp"
	certificatesv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	"k8s.io/client-go/kubernetes/fake"
	certificatesclient "k8s.io/client-go/kubernetes/typed/certificates/v1beta1"
	restclient "k8s.io/client-go/rest"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/util/certificate"
	"k8s.io/client-go/util/keyutil"
	kubeletconfig "k8s.io/kubernetes/pkg/kubelet/apis/config"
	"k8s.io/kubernetes/pkg/kubelet/certificate/keyalgorithm"
	"k8s.io/utils/ptr"
)

func copyFile(src, dst string) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer func() {
		cerr := out.Close()
		if err == nil {
			err = cerr
		}
	}()
	_, err = io.Copy(out, in)
	return err
}

func TestLoadClientConfig(t *testing.T) {
	//Create a temporary folder under tmp to store the required certificate files and configuration files.
	fileDir := t.TempDir()
	//Copy the required certificate file to the temporary directory.
	copyFile("./testdata/mycertinvalid.crt", fileDir+"/mycertinvalid.crt")
	copyFile("./testdata/mycertvalid.crt", fileDir+"/mycertvalid.crt")
	copyFile("./testdata/mycertinvalid.key", fileDir+"/mycertinvalid.key")
	copyFile("./testdata/mycertvalid.key", fileDir+"/mycertvalid.key")
	testDataValid := []byte(`
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority: ca-a.crt
    server: https://cluster-a.com
  name: cluster-a
- cluster:
    server: https://cluster-b.com
  name: cluster-b
contexts:
- context:
    cluster: cluster-a
    namespace: ns-a
    user: user-a
  name: context-a
- context:
    cluster: cluster-b
    namespace: ns-b
    user: user-b
  name: context-b
current-context: context-b
users:
- name: user-a
  user:
    client-certificate: mycertvalid.crt
    client-key: mycertvalid.key
- name: user-b
  user:
    client-certificate: mycertvalid.crt
    client-key: mycertvalid.key

`)
	filevalid, err := os.CreateTemp(fileDir, "kubeconfigvalid")
	if err != nil {
		t.Fatal(err)
	}
	// os.CreateTemp also opens the file, and removing it without closing it will result in a failure.
	defer filevalid.Close()
	os.WriteFile(filevalid.Name(), testDataValid, os.FileMode(0755))

	testDataInvalid := []byte(`
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority: ca-a.crt
    server: https://cluster-a.com
  name: cluster-a
- cluster:
    server: https://cluster-b.com
  name: cluster-b
contexts:
- context:
    cluster: cluster-a
    namespace: ns-a
    user: user-a
  name: context-a
- context:
    cluster: cluster-b
    namespace: ns-b
    user: user-b
  name: context-b
current-context: context-b
users:
- name: user-a
  user:
    client-certificate: mycertinvalid.crt
    client-key: mycertinvalid.key
- name: user-b
  user:
    client-certificate: mycertinvalid.crt
    client-key: mycertinvalid.key

`)
	fileinvalid, err := os.CreateTemp(fileDir, "kubeconfiginvalid")
	if err != nil {
		t.Fatal(err)
	}
	defer fileinvalid.Close()
	os.WriteFile(fileinvalid.Name(), testDataInvalid, os.FileMode(0755))

	testDatabootstrap := []byte(`
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority: ca-a.crt
    server: https://cluster-a.com
  name: cluster-a
- cluster:
    server: https://cluster-b.com
  name: cluster-b
contexts:
- context:
    cluster: cluster-a
    namespace: ns-a
    user: user-a
  name: context-a
- context:
    cluster: cluster-b
    namespace: ns-b
    user: user-b
  name: context-b
current-context: context-b
users:
- name: user-a
  user:
   token: mytoken-b
- name: user-b
  user:
   token: mytoken-b
`)
	fileboot, err := os.CreateTemp(fileDir, "kubeconfig")
	if err != nil {
		t.Fatal(err)
	}
	defer fileboot.Close()
	os.WriteFile(fileboot.Name(), testDatabootstrap, os.FileMode(0755))

	dir, err := os.MkdirTemp(fileDir, "k8s-test-certstore-current")
	if err != nil {
		t.Fatalf("Unable to create the test directory %q: %v", dir, err)
	}

	logger, _ := ktesting.NewTestContext(t)
	store, err := certificate.NewFileStoreWithLogger(logger, "kubelet-client", dir, dir, "", "")
	if err != nil {
		t.Errorf("unable to build bootstrap cert store")
	}

	tests := []struct {
		name                 string
		kubeconfigPath       string
		bootstrapPath        string
		certDir              string
		expectedCertConfig   *restclient.Config
		expectedClientConfig *restclient.Config
	}{
		{
			name:           "bootstrapPath is empty",
			kubeconfigPath: filevalid.Name(),
			bootstrapPath:  "",
			certDir:        dir,
			expectedCertConfig: &restclient.Config{
				Host: "https://cluster-b.com",
				TLSClientConfig: restclient.TLSClientConfig{
					CertFile: filepath.Join(fileDir, "mycertvalid.crt"),
					KeyFile:  filepath.Join(fileDir, "mycertvalid.key"),
				},
				BearerToken: "",
			},
			expectedClientConfig: &restclient.Config{
				Host: "https://cluster-b.com",
				TLSClientConfig: restclient.TLSClientConfig{
					CertFile: filepath.Join(fileDir, "mycertvalid.crt"),
					KeyFile:  filepath.Join(fileDir, "mycertvalid.key"),
				},
				BearerToken: "",
			},
		},
		{
			name:           "bootstrap path is set and the contents of kubeconfigPath are valid",
			kubeconfigPath: filevalid.Name(),
			bootstrapPath:  fileboot.Name(),
			certDir:        dir,
			expectedCertConfig: &restclient.Config{
				Host: "https://cluster-b.com",
				TLSClientConfig: restclient.TLSClientConfig{
					CertFile: filepath.Join(fileDir, "mycertvalid.crt"),
					KeyFile:  filepath.Join(fileDir, "mycertvalid.key"),
				},
				BearerToken: "",
			},
			expectedClientConfig: &restclient.Config{
				Host: "https://cluster-b.com",
				TLSClientConfig: restclient.TLSClientConfig{
					CertFile: filepath.Join(fileDir, "mycertvalid.crt"),
					KeyFile:  filepath.Join(fileDir, "mycertvalid.key"),
				},
				BearerToken: "",
			},
		},
		{
			name:           "bootstrap path is set and the contents of kubeconfigPath are not valid",
			kubeconfigPath: fileinvalid.Name(),
			bootstrapPath:  fileboot.Name(),
			certDir:        dir,
			expectedCertConfig: &restclient.Config{
				Host:            "https://cluster-b.com",
				TLSClientConfig: restclient.TLSClientConfig{},
				BearerToken:     "mytoken-b",
			},
			expectedClientConfig: &restclient.Config{
				Host: "https://cluster-b.com",
				TLSClientConfig: restclient.TLSClientConfig{
					CertFile: store.CurrentPath(),
					KeyFile:  store.CurrentPath(),
				},
				BearerToken: "",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			certConfig, clientConfig, err := LoadClientConfig(logger, test.kubeconfigPath, test.bootstrapPath, test.certDir)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(certConfig, test.expectedCertConfig) {
				t.Errorf("Unexpected certConfig: %s", cmp.Diff(certConfig, test.expectedCertConfig))
			}
			if !reflect.DeepEqual(clientConfig, test.expectedClientConfig) {
				t.Errorf("Unexpected clientConfig: %s", cmp.Diff(clientConfig, test.expectedClientConfig))
			}
		})
	}
}

func TestLoadRESTClientConfig(t *testing.T) {
	testData := []byte(`
apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority: ca-a.crt
    server: https://cluster-a.com
  name: cluster-a
- cluster:
    certificate-authority-data: VGVzdA==
    server: https://cluster-b.com
  name: cluster-b
contexts:
- context:
    cluster: cluster-a
    namespace: ns-a
    user: user-a
  name: context-a
- context:
    cluster: cluster-b
    namespace: ns-b
    user: user-b
  name: context-b
current-context: context-b
users:
- name: user-a
  user:
    token: mytoken-a
- name: user-b
  user:
    token: mytoken-b
`)
	f, err := os.CreateTemp("", "kubeconfig")
	if err != nil {
		t.Fatal(err)
	}
	defer utiltesting.CloseAndRemove(t, f)
	f.Write(testData)

	config, err := loadRESTClientConfig(f.Name())
	if err != nil {
		t.Fatal(err)
	}

	expectedConfig := &restclient.Config{
		Host: "https://cluster-b.com",
		TLSClientConfig: restclient.TLSClientConfig{
			CAData: []byte(`Test`),
		},
		BearerToken: "mytoken-b",
	}

	if !reflect.DeepEqual(config, expectedConfig) {
		t.Errorf("Unexpected config: %s", cmp.Diff(config, expectedConfig))
	}
}

func TestRequestNodeCertificateNoKeyData(t *testing.T) {
	tCtx := ktesting.Init(t)
	certData, err := requestNodeCertificate(tCtx, newClientset(tCtx, fakeClient{}), []byte{}, "fake-node-name")
	if err == nil {
		t.Errorf("Got no error, wanted error an error because there was an empty private key passed in.")
	}
	if certData != nil {
		t.Errorf("Got cert data, wanted nothing as there should have been an error.")
	}
}

func TestRequestNodeCertificateErrorCreatingCSR(t *testing.T) {
	tCtx := ktesting.Init(t)
	client := newClientset(tCtx, fakeClient{
		failureType: createError,
	})
	privateKeyData, err := keyutil.MakeEllipticPrivateKeyPEM()
	if err != nil {
		t.Fatalf("Unable to generate a new private key: %v", err)
	}

	certData, err := requestNodeCertificate(tCtx, client, privateKeyData, "fake-node-name")
	if err == nil {
		t.Errorf("Got no error, wanted error an error because client.Create failed.")
	}
	if certData != nil {
		t.Errorf("Got cert data, wanted nothing as there should have been an error.")
	}
}

func TestRequestNodeCertificate(t *testing.T) {
	tCtx := ktesting.Init(t)
	privateKeyData, err := keyutil.MakeEllipticPrivateKeyPEM()
	if err != nil {
		t.Fatalf("Unable to generate a new private key: %v", err)
	}

	certData, err := requestNodeCertificate(tCtx, newClientset(tCtx, fakeClient{}), privateKeyData, "fake-node-name")
	if err != nil {
		t.Errorf("Got %v, wanted no error.", err)
	}
	if certData == nil {
		t.Errorf("Got nothing, expected a CSR.")
	}
}

type failureType int

const (
	noError failureType = iota
	createError
	certificateSigningRequestDenied
)

type fakeClient struct {
	certificatesclient.CertificateSigningRequestInterface
	failureType failureType
}

func newClientset(tCtx ktesting.TContext, opts fakeClient) *fake.Clientset {
	f := fake.NewSimpleClientset()
	switch opts.failureType {
	case createError:
		f.PrependReactor("create", "certificatesigningrequests", func(action clienttesting.Action) (handled bool, ret runtime.Object, err error) {
			switch action.GetResource().Version {
			case "v1":
				return true, nil, fmt.Errorf("create error")
			default:
				return true, nil, apierrors.NewNotFound(certificatesv1.Resource("certificatesigningrequests"), "")
			}
		})
	default:
		f.PrependReactor("create", "certificatesigningrequests", func(action clienttesting.Action) (handled bool, ret runtime.Object, err error) {
			switch action.GetResource().Version {
			case "v1":
				return true, &certificatesv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: "fake-certificate-signing-request-name", UID: "fake-uid"}}, nil
			default:
				return true, nil, apierrors.NewNotFound(certificatesv1.Resource("certificatesigningrequests"), "")
			}
		})
		f.PrependReactor("list", "certificatesigningrequests", func(action clienttesting.Action) (handled bool, ret runtime.Object, err error) {
			switch action.GetResource().Version {
			case "v1":
				return true, &certificatesv1.CertificateSigningRequestList{Items: []certificatesv1.CertificateSigningRequest{{ObjectMeta: metav1.ObjectMeta{Name: "fake-certificate-signing-request-name", UID: "fake-uid"}}}}, nil
			default:
				return true, nil, apierrors.NewNotFound(certificatesv1.Resource("certificatesigningrequests"), "")
			}
		})
		f.PrependWatchReactor("certificatesigningrequests", func(action clienttesting.Action) (handled bool, ret watch.Interface, err error) {
			switch action.GetResource().Version {
			case "v1":
				w := watch.NewFakeWithOptions(watch.FakeOptions{ChannelSize: 1, Logger: new(tCtx.Logger())})
				w.Add(opts.generateCSR())
				w.Stop()
				return true, w, nil

			default:
				return true, nil, apierrors.NewNotFound(certificatesv1.Resource("certificatesigningrequests"), "")
			}
		})
	}
	return f
}

func (c fakeClient) generateCSR() runtime.Object {
	var condition certificatesv1.CertificateSigningRequestCondition
	var certificateData []byte
	if c.failureType == certificateSigningRequestDenied {
		condition = certificatesv1.CertificateSigningRequestCondition{
			Type: certificatesv1.CertificateDenied,
		}
	} else {
		condition = certificatesv1.CertificateSigningRequestCondition{
			Type: certificatesv1.CertificateApproved,
		}
		certificateData = []byte(`issued certificate`)
	}

	csr := certificatesv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{
			UID: "fake-uid",
		},
		Status: certificatesv1.CertificateSigningRequestStatus{
			Conditions: []certificatesv1.CertificateSigningRequestCondition{
				condition,
			},
			Certificate: certificateData,
		},
	}
	return &csr
}

func TestLoadOrGenerateKeyFile(t *testing.T) {
	p256 := ptr.To(kubeletconfig.CertificateKeyAlgorithmECDSAP256)
	p384 := ptr.To(kubeletconfig.CertificateKeyAlgorithmECDSAP384)
	tests := []struct {
		name         string
		existing     *kubeletconfig.CertificateKeyAlgorithmType
		keyAlgorithm *kubeletconfig.CertificateKeyAlgorithmType
		wantReused   bool
	}{
		{name: "no key, default algorithm", keyAlgorithm: nil},
		{name: "no key, P-256", keyAlgorithm: p256},
		{name: "matching key is reused", existing: p256, keyAlgorithm: p256, wantReused: true},
		{name: "default algorithm reuses P-384 key", existing: p384, keyAlgorithm: nil, wantReused: true},
		{name: "P-384 key replaced when P-256 is configured", existing: p384, keyAlgorithm: p256},
		{name: "P-256 key replaced under default algorithm", existing: p256, keyAlgorithm: nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyPath := filepath.Join(t.TempDir(), tmpPrivateKeyFile)
			var existingData []byte
			if tc.existing != nil {
				key, err := keyalgorithm.KeyGeneratorFunc(tc.existing)()
				if err != nil {
					t.Fatal(err)
				}
				if existingData, err = keyutil.MarshalPrivateKeyToPEM(key); err != nil {
					t.Fatal(err)
				}
				if err := keyutil.WriteKey(keyPath, existingData); err != nil {
					t.Fatal(err)
				}
			}

			data, err := loadOrGenerateKeyFile(keyPath, tc.keyAlgorithm)
			if err != nil {
				t.Fatalf("loadOrGenerateKeyFile: %v", err)
			}
			if reused := bytes.Equal(data, existingData); reused != tc.wantReused {
				t.Errorf("key reused = %v, want %v", reused, tc.wantReused)
			}
			key, err := keyutil.ParsePrivateKeyPEM(data)
			if err != nil {
				t.Fatal(err)
			}
			if !keyMatches(tc.keyAlgorithm, key) {
				t.Errorf("returned key does not match algorithm %v", ptr.Deref(tc.keyAlgorithm, "default"))
			}
			onDisk, err := os.ReadFile(keyPath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(onDisk, data) {
				t.Error("key on disk differs from returned key")
			}
		})
	}
}

// Kubelets older than 1.38 can't parse ML-DSA keys and fail to start if one is in
// tmpPrivateKeyFile, so only keys they can read may be cached there.
func TestTmpKeyPathKeepsMLDSAOutOfLegacyFile(t *testing.T) {
	dir := t.TempDir()
	if got, want := tmpKeyPath(dir, nil), filepath.Join(dir, tmpPrivateKeyFile); got != want {
		t.Errorf("default algorithm: got %s, want %s", got, want)
	}
	for _, algo := range kubeletconfig.ValidCertificateKeyAlgorithms {
		want := filepath.Join(dir, tmpPrivateKeyFile)
		if keyalgorithm.IsMLDSA(&algo) {
			want = filepath.Join(dir, tmpMLDSAPrivateKeyFile)
		}
		if got := tmpKeyPath(dir, &algo); got != want {
			t.Errorf("%s: got %s, want %s", algo, got, want)
		}
	}
}

func TestRequestNodeCertificateWithFallback(t *testing.T) {
	p384 := ptr.To(kubeletconfig.CertificateKeyAlgorithmECDSAP384)
	tests := []struct {
		name     string
		refusal  string // how the cluster treats an ML-DSA request: "", "invalid", "failed" or "denied"
		fallback *kubeletconfig.CertificateKeyAlgorithmType
		wantKeys []string // key of each CSR created
		wantErr  bool
	}{
		{name: "ML-DSA accepted", fallback: p384, wantKeys: []string{"ML-DSA-87"}},
		{name: "rejected as invalid: falls back", refusal: "invalid", fallback: p384, wantKeys: []string{"ML-DSA-87", "P-384"}},
		{name: "marked Failed by the signer: falls back", refusal: "failed", fallback: p384, wantKeys: []string{"ML-DSA-87", "P-384"}},
		{name: "denied: no fallback", refusal: "denied", fallback: p384, wantKeys: []string{"ML-DSA-87"}, wantErr: true},
		{name: "no fallback configured", refusal: "invalid", wantKeys: []string{"ML-DSA-87"}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tCtx := ktesting.Init(t)
			dir := t.TempDir()
			mldsa87 := ptr.To(kubeletconfig.CertificateKeyAlgorithmMLDSA87)
			keyData, err := loadOrGenerateKeyFile(tmpKeyPath(dir, mldsa87), mldsa87)
			if err != nil {
				t.Fatal(err)
			}

			var keys []string
			client := fake.NewSimpleClientset()
			client.PrependReactor("create", "certificatesigningrequests", func(action clienttesting.Action) (bool, runtime.Object, error) {
				req := action.(clienttesting.CreateAction).GetObject().(*certificatesv1.CertificateSigningRequest)
				keys = append(keys, csrKeyName(t, req.Spec.Request))
				if keys[len(keys)-1] == "ML-DSA-87" && tc.refusal == "invalid" {
					return true, nil, apierrors.NewInvalid(schema.GroupKind{Group: "certificates.k8s.io", Kind: "CertificateSigningRequest"}, req.Name, nil)
				}
				return true, &certificatesv1.CertificateSigningRequest{ObjectMeta: metav1.ObjectMeta{Name: req.Name, UID: "fake-uid"}}, nil
			})
			client.PrependReactor("list", "certificatesigningrequests", func(action clienttesting.Action) (bool, runtime.Object, error) {
				return true, &certificatesv1.CertificateSigningRequestList{}, nil
			})
			client.PrependWatchReactor("certificatesigningrequests", func(action clienttesting.Action) (bool, watch.Interface, error) {
				condition := certificatesv1.CertificateSigningRequestCondition{Type: certificatesv1.CertificateApproved}
				var certificate []byte
				switch {
				case keys[len(keys)-1] == "ML-DSA-87" && tc.refusal == "failed":
					condition.Type = certificatesv1.CertificateFailed
				case keys[len(keys)-1] == "ML-DSA-87" && tc.refusal == "denied":
					condition.Type = certificatesv1.CertificateDenied
				default:
					certificate = []byte("issued certificate")
				}
				w := watch.NewFakeWithOptions(watch.FakeOptions{ChannelSize: 1, Logger: new(tCtx.Logger())})
				w.Add(&certificatesv1.CertificateSigningRequest{
					ObjectMeta: metav1.ObjectMeta{UID: "fake-uid"},
					Status: certificatesv1.CertificateSigningRequestStatus{
						Conditions:  []certificatesv1.CertificateSigningRequestCondition{condition},
						Certificate: certificate,
					},
				})
				w.Stop()
				return true, w, nil
			})

			certData, certKeyData, err := requestNodeCertificateWithFallback(tCtx, client, keyData, "fake-node-name", tmpKeyPath(dir, tc.fallback), tc.fallback)
			if fmt.Sprint(keys) != fmt.Sprint(tc.wantKeys) {
				t.Errorf("CSR keys = %v, want %v", keys, tc.wantKeys)
			}
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if certData == nil {
				t.Fatal("no certificate returned")
			}
			key, err := keyutil.ParsePrivateKeyPEM(certKeyData)
			if err != nil {
				t.Fatal(err)
			}
			want := tc.wantKeys[len(tc.wantKeys)-1]
			if got := publicKeyName(publicKeyOf(t, key)); got != want {
				t.Errorf("returned key = %s, want %s", got, want)
			}
			cachePath := tmpKeyPath(dir, mldsa87)
			if want != "ML-DSA-87" {
				cachePath = tmpKeyPath(dir, tc.fallback)
			}
			onDisk, err := os.ReadFile(cachePath)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(onDisk, certKeyData) {
				t.Error("cached key differs from the key the certificate was issued for")
			}
			// A kubelet rolled back to before 1.38 reads this file and cannot parse ML-DSA keys.
			if legacy, err := os.ReadFile(filepath.Join(dir, tmpPrivateKeyFile)); err == nil {
				if key, err := keyutil.ParsePrivateKeyPEM(legacy); err != nil || publicKeyName(publicKeyOf(t, key)) == "ML-DSA-87" {
					t.Errorf("%s holds a key older kubelets cannot read", tmpPrivateKeyFile)
				}
			}
		})
	}
}

func csrKeyName(t *testing.T, csrPEM []byte) string {
	t.Helper()
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		t.Fatal("CSR is not PEM encoded")
	}
	cr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return publicKeyName(cr.PublicKey)
}

func publicKeyOf(t *testing.T, key any) any {
	t.Helper()
	signer, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		t.Fatalf("key %T has no public key", key)
	}
	return signer.Public()
}

func publicKeyName(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k.Curve.Params().Name
	case *mldsa.PublicKey:
		if k.Parameters() == mldsa.MLDSA87() {
			return "ML-DSA-87"
		}
	}
	return fmt.Sprintf("%T", pub)
}
