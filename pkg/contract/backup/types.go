package backup

import "github.com/Asutorufa/yuhaiin/pkg/contract/backup/recovery"

// Option is the S3 destination and schedule of encrypted full backups.
type Option struct {
	S3       S3               `json:"s3"`
	Recovery *recovery.Policy `json:"recovery,omitzero"`
}

type S3 struct {
	Enabled      bool   `json:"enabled"`
	AccessKey    string `json:"accessKey" secret:"true"`
	SecretKey    string `json:"secretKey" secret:"true"`
	Bucket       string `json:"bucket"`
	Region       string `json:"region"`
	EndpointURL  string `json:"endpointUrl" secret:"url" privilege:"secrets:manage"`
	UsePathStyle bool   `json:"usePathStyle"`
	StorageClass string `json:"storageClass"`
}
