// SPDX-License-Identifier: Apache-2.0
//
// IMS/onramp deployment fix: the aether-onramp SD-Core issues a separate
// self-signed cert per NF with NO shared CA, so SBI peers can only be trusted
// with TLS verification disabled (the stock 3.x NFs already behave this way).
// The omec openapi clients leave HTTPClient nil -> &http.Client{} -> they use
// http.DefaultTransport, so flipping it here at process init covers ALL outbound
// SBI calls (NRF register/discover, UDM, PCF/PA, AMF callbacks).

package main

import (
	"crypto/tls"
	"net/http"
)

func init() {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		if t.TLSClientConfig == nil {
			t.TLSClientConfig = &tls.Config{} //nolint:gosec
		}
		t.TLSClientConfig.InsecureSkipVerify = true //nolint:gosec
	}
}
