package mise

import "github.com/getplumber/plumber/v1/internal/config/setting"

type Config struct {
	setting.Toggle

	Required setting.Toggle `json:"required"`

	LocalFiles setting.Toggle `json:"local_files"`
}

func defaultConfig() Config {
	return Config{Enabled: true, LocalFiles: setting.Toggle{Enabled: true}}
}
