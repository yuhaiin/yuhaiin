package oidclogin

import (
	"net/url"
	"strings"
)

func validOIDCConfiguration(p Provider) bool {
	if !p.IsOIDC() {
		return p.Issuer == ""
	}
	if len(p.Issuer) > 2048 || len(p.Name) > 128 || strings.TrimSpace(p.Name) == "" {
		return false
	}
	issuer, err := url.Parse(p.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return false
	}
	callback, err := url.Parse(p.RedirectURL)
	return err == nil && callback.Scheme == "https"
}

func ValidConfiguration(p Provider) bool {
	return ValidProvider(p.Provider) && validOIDCConfiguration(p) && len(p.Name) <= 128 && len(p.ClientID) <= 512 && strings.TrimSpace(p.ClientID) != "" && len(p.ClientSecret) <= 2048 && len(p.RedirectURL) <= 2048 && validOAuthCallback(p.Provider, p.RedirectURL)
}
