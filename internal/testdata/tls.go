package testdata

import (
	_ "embed"
	"encoding/base64"
)

//go:embed ca.pem
var CACertificatePEM []byte

var CACertificateBase64 = []byte(base64.StdEncoding.EncodeToString(CACertificatePEM))

//go:embed leaf.pem
var LeafCertificatePEM []byte

var LeafCertificateBase64 = []byte(base64.StdEncoding.EncodeToString(LeafCertificatePEM))

//go:embed leaf.key
var LeafPrivateKeyPEM []byte

var LeafPrivateKeyBase64 = []byte(base64.StdEncoding.EncodeToString(LeafPrivateKeyPEM))
