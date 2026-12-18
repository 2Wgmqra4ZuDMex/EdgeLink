package domain

// CloudflareLink is an explicit ownership confirmation, never inferred from IP.
// OriginalID survives machine deletion. Version is opaque to prevent ABA on re-link.
type CloudflareLink struct {
	ZoneID      string  `json:"zone_id"`
	ZoneName    string  `json:"zone_name"`
	RecordID    string  `json:"record_id"`
	AccessID    string  `json:"access_id"`
	MachineID   *string `json:"machine_id"`
	OriginalID  string  `json:"original_id"`
	MachineName string  `json:"machine_name"`
	MachineIP   string  `json:"machine_ip"`
	CurrentIP   *string `json:"current_ip"`
	CurrentName *string `json:"current_name"`
	Name        string  `json:"name"`
	Type        string  `json:"type"`
	Content     string  `json:"content"`
	Proxied     bool    `json:"proxied"`
	TTL         int     `json:"ttl"`
	ModifiedOn  string  `json:"modified_on"`
	Version     string  `json:"version"`
}
