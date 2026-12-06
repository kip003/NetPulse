package models

import (
	"strings"
)

type LegacySSHConfig struct {
	Enabled                 bool     `json:"enabled" yaml:"enabled"`
	Ciphers                 []string `json:"ciphers" yaml:"ciphers,omitempty"`
	KexAlgorithms           []string `json:"kex_algorithms" yaml:"kex_algorithms,omitempty"`
	ServerHostKeyAlgorithms []string `json:"server_host_key_algorithms" yaml:"server_host_key_algorithms,omitempty"`
}

func (l *LegacySSHConfig) FromDict(data map[string]interface{}) error {
	if data == nil {
		return nil
	}
	if enabled, ok := data["enabled"].(bool); ok {
		l.Enabled = enabled
	}
	if ciphers, ok := data["ciphers"].([]interface{}); ok {
		for _, cipher := range ciphers {
			if s, ok := cipher.(string); ok {
				l.Ciphers = append(l.Ciphers, s)
			}
		}
	}
	if kexAlgorithms, ok := data["kex_algorithms"].([]interface{}); ok {
		for _, kex := range kexAlgorithms {
			if s, ok := kex.(string); ok {
				l.KexAlgorithms = append(l.KexAlgorithms, s)
			}
		}
	}
	if serverHostKeyAlgorithms, ok := data["server_host_key_algorithms"].([]interface{}); ok {
		for _, algorithm := range serverHostKeyAlgorithms {
			if s, ok := algorithm.(string); ok {
				l.ServerHostKeyAlgorithms = append(l.ServerHostKeyAlgorithms, s)
			}
		}
	}
	return nil
}

func (l *LegacySSHConfig) ToDict() map[string]interface{} {
	return map[string]interface{}{
		"enabled":                    l.Enabled,
		"ciphers":                    l.Ciphers,
		"kex_algorithms":             l.KexAlgorithms,
		"server_host_key_algorithms": l.ServerHostKeyAlgorithms,
	}
}

func (l *LegacySSHConfig) GetOpenSSHOptions() []string {
	options := []string{}
	if len(l.Ciphers) > 0 {
		options = append(options, "-o", "Ciphers="+strings.Join(l.Ciphers, ","))
	}
	if len(l.KexAlgorithms) > 0 {
		options = append(options, "-o", "KexAlgorithms="+strings.Join(l.KexAlgorithms, ","))
	}
	if len(l.ServerHostKeyAlgorithms) > 0 {
		options = append(options, "-o", "HostKeyAlgorithms="+strings.Join(l.ServerHostKeyAlgorithms, ","))
		options = append(options, "-o", "PubkeyAcceptedKeyTypes="+strings.Join(l.ServerHostKeyAlgorithms, ","))
	}
	return options
}

type Device struct {
	ID          string            `json:"id" yaml:"id"`
	Name        string            `json:"name" yaml:"name"`
	Host        string            `json:"host" yaml:"host"`
	Port        int               `json:"port" yaml:"port"`
	Username    *string           `json:"username,omitempty" yaml:"username,omitempty"`
	AuthType    string            `json:"auth_type" yaml:"auth_type"`
	Password    *string           `json:"-" yaml:"-"`
	KeyPath     *string           `json:"key_path,omitempty" yaml:"key_path,omitempty"`
	DeviceType  string            `json:"device_type" yaml:"device_type"`
	Groups      []string          `json:"groups" yaml:"groups"`
	Tags        map[string]string `json:"tags" yaml:"tags"`
	LegacySSH   LegacySSHConfig   `json:"legacy_ssh" yaml:"legacy_ssh"`
	Description string            `json:"description" yaml:"description"`
}

func (d *Device) GetUsername() string {
	if d.Username != nil {
		return *d.Username
	}
	return ""
}

func (d *Device) GetPassword() string {
	if d.Password != nil {
		return *d.Password
	}
	return ""
}

func (d *Device) GetKeyPath() string {
	if d.KeyPath != nil {
		return *d.KeyPath
	}
	return ""
}

func (d *Device) FromDict(data map[string]interface{}) error {
	if data == nil {
		return nil
	}
	if v, ok := data["id"].(string); ok {
		d.ID = v
	}
	if v, ok := data["name"].(string); ok {
		d.Name = v
	}
	if v, ok := data["host"].(string); ok {
		d.Host = v
	}
	if v, ok := data["port"].(int); ok {
		d.Port = v
	} else if v, ok := data["port"].(float64); ok {
		d.Port = int(v)
	}
	if username, ok := data["username"].(string); ok {
		d.Username = &username
	}
	if v, ok := data["auth_type"].(string); ok {
		d.AuthType = v
	}
	if password, ok := data["password"].(string); ok {
		d.Password = &password
	}
	if keyPath, ok := data["key_path"].(string); ok {
		d.KeyPath = &keyPath
	}
	if v, ok := data["device_type"].(string); ok {
		d.DeviceType = v
	}
	if groups, ok := data["groups"].([]interface{}); ok {
		d.Groups = make([]string, 0, len(groups))
		for _, g := range groups {
			if s, ok := g.(string); ok {
				d.Groups = append(d.Groups, s)
			}
		}
	} else if groups, ok := data["groups"].([]string); ok {
		d.Groups = groups
	}
	if tags, ok := data["tags"].(map[string]interface{}); ok {
		d.Tags = make(map[string]string, len(tags))
		for k, v := range tags {
			if s, ok := v.(string); ok {
				d.Tags[k] = s
			}
		}
	} else if tags, ok := data["tags"].(map[string]string); ok {
		d.Tags = tags
	}
	if legacySSH, ok := data["legacy_ssh"].(map[string]interface{}); ok {
		err := d.LegacySSH.FromDict(legacySSH)
		if err != nil {
			return err
		}
	}
	if v, ok := data["description"].(string); ok {
		d.Description = v
	}
	return nil
}

func (d *Device) ToDict() map[string]interface{} {
	dict := map[string]interface{}{
		"id":          d.ID,
		"name":        d.Name,
		"host":        d.Host,
		"port":        d.Port,
		"auth_type":   d.AuthType,
		"device_type": d.DeviceType,
		"groups":      d.Groups,
		"tags":        d.Tags,
		"legacy_ssh":  d.LegacySSH.ToDict(),
		"description": d.Description,
	}
	if d.Username != nil {
		dict["username"] = *d.Username
	}
	if d.KeyPath != nil {
		dict["key_path"] = *d.KeyPath
	}
	return dict
}

func (d *Device) MatchesFilter(groupFilter *string, tagFilters map[string]string, typeFilter *string, query *string) bool {
	if groupFilter != nil && *groupFilter != "" {
		target := strings.ToLower(*groupFilter)
		found := false
		for _, g := range d.Groups {
			if strings.ToLower(g) == target {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}

	if typeFilter != nil && *typeFilter != "" {
		if strings.ToLower(d.DeviceType) != strings.ToLower(*typeFilter) {
			return false
		}
	}

	if tagFilters != nil {
		for k, v := range tagFilters {
			val := d.Tags[k]
			if val == "" || strings.ToLower(val) != strings.ToLower(v) {
				return false
			}
		}
	}

	if query != nil && *query != "" {
		q := strings.ToLower(*query)
		inID := strings.Contains(strings.ToLower(d.ID), q)
		inName := strings.Contains(strings.ToLower(d.Name), q)
		inHost := strings.Contains(strings.ToLower(d.Host), q)
		inUser := d.Username != nil && strings.Contains(strings.ToLower(*d.Username), q)
		inGroups := false
		for _, g := range d.Groups {
			if strings.Contains(strings.ToLower(g), q) {
				inGroups = true
				break
			}
		}
		inTags := false
		for k, v := range d.Tags {
			if strings.Contains(strings.ToLower(k), q) || strings.Contains(strings.ToLower(v), q) {
				inTags = true
				break
			}
		}
		if !inID && !inName && !inHost && !inUser && !inGroups && !inTags {
			return false
		}
	}

	return true
}

type SavedSession struct {
	ID          string            `json:"id" yaml:"id"`
	Name        string            `json:"name" yaml:"name"`
	Host        string            `json:"host" yaml:"host"`
	Port        int               `json:"port" yaml:"port"`
	Username    string            `json:"username" yaml:"username"`
	AuthType    string            `json:"auth_type" yaml:"auth_type"`
	KeyPath     *string           `json:"key_path,omitempty" yaml:"key_path,omitempty"`
	DeviceType  string            `json:"device_type" yaml:"device_type"`
	Groups      []string          `json:"groups" yaml:"groups"`
	Tags        map[string]string `json:"tags" yaml:"tags"`
	LegacySSH   LegacySSHConfig   `json:"legacy_ssh" yaml:"legacy_ssh"`
	Description string            `json:"description" yaml:"description"`
}

func (s *SavedSession) GetKeyPath() string {
	if s.KeyPath != nil {
		return *s.KeyPath
	}
	return ""
}

func (s *SavedSession) FromDict(data map[string]interface{}) error {
	if data == nil {
		return nil
	}
	if v, ok := data["id"].(string); ok {
		s.ID = v
	}
	if v, ok := data["name"].(string); ok {
		s.Name = v
	}
	if v, ok := data["host"].(string); ok {
		s.Host = v
	}
	if v, ok := data["port"].(int); ok {
		s.Port = v
	} else if v, ok := data["port"].(float64); ok {
		s.Port = int(v)
	}
	if v, ok := data["username"].(string); ok {
		s.Username = v
	}
	if v, ok := data["auth_type"].(string); ok {
		s.AuthType = v
	}
	if keyPath, ok := data["key_path"].(string); ok {
		s.KeyPath = &keyPath
	}
	if v, ok := data["device_type"].(string); ok {
		s.DeviceType = v
	}
	if groups, ok := data["groups"].([]interface{}); ok {
		s.Groups = make([]string, 0, len(groups))
		for _, g := range groups {
			if str, ok := g.(string); ok {
				s.Groups = append(s.Groups, str)
			}
		}
	} else if groups, ok := data["groups"].([]string); ok {
		s.Groups = groups
	}
	if tags, ok := data["tags"].(map[string]interface{}); ok {
		s.Tags = make(map[string]string, len(tags))
		for k, v := range tags {
			if str, ok := v.(string); ok {
				s.Tags[k] = str
			}
		}
	} else if tags, ok := data["tags"].(map[string]string); ok {
		s.Tags = tags
	}
	if legacySSH, ok := data["legacy_ssh"].(map[string]interface{}); ok {
		err := s.LegacySSH.FromDict(legacySSH)
		if err != nil {
			return err
		}
	}
	if v, ok := data["description"].(string); ok {
		s.Description = v
	}
	return nil
}

func (s *SavedSession) ToDict() map[string]interface{} {
	dict := map[string]interface{}{
		"id":          s.ID,
		"name":        s.Name,
		"host":        s.Host,
		"port":        s.Port,
		"username":    s.Username,
		"auth_type":   s.AuthType,
		"device_type": s.DeviceType,
		"groups":      s.Groups,
		"tags":        s.Tags,
		"legacy_ssh":  s.LegacySSH.ToDict(),
		"description": s.Description,
	}
	if s.KeyPath != nil {
		dict["key_path"] = *s.KeyPath
	}
	return dict
}

func (s *SavedSession) ToDevice(password *string) *Device {
	return &Device{
		ID:          s.ID,
		Name:        s.Name,
		Host:        s.Host,
		Port:        s.Port,
		Username:    &s.Username,
		AuthType:    s.AuthType,
		Password:    password,
		KeyPath:     s.KeyPath,
		DeviceType:  s.DeviceType,
		Groups:      s.Groups,
		Tags:        s.Tags,
		LegacySSH:   s.LegacySSH,
		Description: s.Description,
	}
}
