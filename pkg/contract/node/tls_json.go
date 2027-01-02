package node

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
)

// wireTLS also accepts the members of earlier versions: enable, and a list of
// PEM blobs in ca_cert.
type wireTLS struct {
	Enable             *bool    `json:"enable"`
	ServerNames        []string `json:"servernames"`
	CACert             pemList  `json:"ca_cert"`
	InsecureSkipVerify bool     `json:"insecure_skip_verify"`
	NextProtos         []string `json:"next_protos"`
	ECHConfig          []byte   `json:"ech_config"`
}

func (w wireTLS) tls() TLS {
	return TLS{
		ServerNames: w.ServerNames, CACert: w.CACert, InsecureSkipVerify: w.InsecureSkipVerify,
		NextProtos: w.NextProtos, ECHConfig: w.ECHConfig,
	}
}

func (t *TLS) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	var wire wireTLS
	if err := json.UnmarshalDecode(dec, &wire); err != nil {
		return err
	}
	*t = wire.tls()
	return nil
}

// pemList decodes one PEM bundle, or a list that it joins into one.
type pemList []byte

func (p *pemList) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() != '[' {
		return json.UnmarshalDecode(dec, (*[]byte)(p))
	}
	var items [][]byte
	if err := json.UnmarshalDecode(dec, &items); err != nil {
		return err
	}
	*p = nil
	for _, item := range items {
		if len(*p) != 0 && !bytes.HasSuffix(*p, []byte("\n")) {
			*p = append(*p, '\n')
		}
		*p = append(*p, item...)
	}
	return nil
}

// UnmarshalJSONFrom turns a tls layer that an earlier version saved with
// "enable": false into none. Such a layer passed traffic through unchanged.
func (x *Protocol) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type plain Protocol
	var wire struct {
		plain
		TLS *wireTLS `json:"tls"` // hides plain.TLS
	}
	if err := json.UnmarshalDecode(dec, &wire); err != nil {
		return err
	}
	*x = Protocol(wire.plain)
	switch {
	case wire.TLS == nil:
	case x.Type == "tls" && wire.TLS.Enable != nil && !*wire.TLS.Enable:
		x.Type, x.None = "none", &None{}
	default:
		x.TLS = new(wire.TLS.tls())
	}
	return nil
}
