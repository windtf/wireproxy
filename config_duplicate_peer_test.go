package wireproxy

import "testing"

func TestParsePeersRejectsDuplicatePublicKey(t *testing.T) {
	const config = `
[Peer]
PublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=
AllowedIPs = 10.0.0.2/32
Endpoint = 127.0.0.1:51820

[Peer]
PublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=
AllowedIPs = 10.0.0.3/32
Endpoint = 127.0.0.2:51820`

	iniData, err := loadIniConfig(config)
	if err != nil {
		t.Fatal(err)
	}

	var peers []PeerConfig
	if err := ParsePeers(iniData, &peers); err == nil {
		t.Fatal("expected duplicate peer PublicKey to be rejected")
	}
}
