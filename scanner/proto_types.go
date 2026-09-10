package scanner

// Routing advertisements observed in captured packets. These do not represent
// complete routing tables or reconstructed BGP sessions.

type RIPInfo struct {
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination,omitempty"`
	Metric      uint32 `json:"metric,omitempty"`
}

type BGPInfo struct {
	Asn        uint32   `json:"asn,omitempty"`
	NeighborIp string   `json:"neighbor_ip,omitempty"`
	Nlri       []string `json:"nlri,omitempty"`
}

type OSPFInfo struct {
	RouterId string `json:"router_id,omitempty"`
	AreaId   string `json:"area_id,omitempty"`
	LsaType  string `json:"lsa_type,omitempty"`
}
