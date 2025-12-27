package testdata

import (
	_ "embed"
	"encoding/base64"
)

//go:embed ca.pem
var CACertificatePEM []byte

var CACertificateBase64 = []byte(base64.StdEncoding.EncodeToString(CACertificatePEM))
