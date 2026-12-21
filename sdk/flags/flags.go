// Package flags evaluates ordered rollout rules without sending user data to Rastro.
package flags

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
)

type Subject struct {
	ID         string         `json:"id"`
	Groups     []string       `json:"groups,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}
type Condition struct {
	Property string `json:"property"`
	Op       string `json:"op"`
	Value    any    `json:"value,omitempty"`
}
type Rule struct {
	Group      string      `json:"group,omitempty"`
	Conditions []Condition `json:"conditions,omitempty"`
	Percent    int         `json:"percent"`
}
type Flag struct {
	Key         string `json:"key"`
	Description string `json:"description,omitempty"`
	Enabled     bool   `json:"enabled"`
	Rules       []Rule `json:"rules"`
}
type Config struct {
	Revision int64  `json:"revision"`
	Flags    []Flag `json:"flags"`
}
type Decision struct {
	Enabled bool   `json:"enabled"`
	Rule    int    `json:"rule"` // 1-based. Zero means no matching rule.
	Bucket  int    `json:"bucket"`
	Reason  string `json:"reason"`
}

var identifier = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$`)

func number(x any) (float64, bool) {
	var f float64
	switch v := x.(type) {
	case int:
		f = float64(v)
	case int8:
		f = float64(v)
	case int16:
		f = float64(v)
	case int32:
		f = float64(v)
	case int64:
		f = float64(v)
	case uint:
		f = float64(v)
	case uint64:
		f = float64(v)
	case float32:
		f = float64(v)
	case float64:
		f = v
	case json.Number:
		var err error
		f, err = v.Float64()
		if err != nil {
			return 0, false
		}
	default:
		return 0, false
	}
	return f, !math.IsNaN(f) && math.Abs(f) <= 9007199254740991
}
func scalar(x any) bool {
	switch v := x.(type) {
	case bool:
		return true
	case string:
		return len(v) <= 160
	}
	_, ok := number(x)
	return ok
}
func (s Subject) Valid() bool {
	if strings.TrimSpace(s.ID) == "" || len(s.ID) > 256 || len(s.Groups) > 64 || len(s.Properties) > 64 {
		return false
	}
	for _, g := range s.Groups {
		if !identifier.MatchString(g) {
			return false
		}
	}
	for k, v := range s.Properties {
		if !identifier.MatchString(k) || !scalar(v) {
			return false
		}
	}
	return true
}
func (c Config) Validate() error {
	if c.Revision < 0 || len(c.Flags) > 100 {
		return fmt.Errorf("invalid revision or flag count")
	}
	seen := map[string]bool{}
	for _, f := range c.Flags {
		if !identifier.MatchString(f.Key) || seen[f.Key] || len(f.Description) > 320 || len(f.Rules) < 1 || len(f.Rules) > 20 {
			return fmt.Errorf("invalid flag or duplicate key")
		}
		seen[f.Key] = true
		for i, r := range f.Rules {
			if r.Percent < 0 || r.Percent > 100 || len(r.Conditions) > 12 || r.Group != "" && !identifier.MatchString(r.Group) {
				return fmt.Errorf("invalid rule")
			}
			if r.Group == "" && len(r.Conditions) == 0 && i < len(f.Rules)-1 {
				return fmt.Errorf("unconditional rule must be last")
			}
			for _, p := range r.Conditions {
				if !identifier.MatchString(p.Property) {
					return fmt.Errorf("invalid property")
				}
				switch p.Op {
				case "eq", "neq":
					if !scalar(p.Value) {
						return fmt.Errorf("invalid comparison")
					}
				case "gt", "gte", "lt", "lte":
					if _, ok := number(p.Value); !ok {
						return fmt.Errorf("number required")
					}
				case "contains", "prefix":
					if v, ok := p.Value.(string); !ok || len(v) == 0 || len(v) > 160 {
						return fmt.Errorf("text required")
					}
				case "exists":
					if p.Value != nil {
						return fmt.Errorf("unexpected comparison")
					}
				default:
					return fmt.Errorf("invalid operator")
				}
			}
		}
	}
	return nil
}
func (p Condition) matches(props map[string]any) bool {
	v, ok := props[p.Property]
	if !ok || v == nil {
		return false
	}
	if p.Op == "exists" {
		return true
	}
	if n, ok := number(p.Value); ok {
		x, yes := number(v)
		if !yes {
			return false
		}
		switch p.Op {
		case "eq":
			return x == n
		case "neq":
			return x != n
		case "gt":
			return x > n
		case "gte":
			return x >= n
		case "lt":
			return x < n
		case "lte":
			return x <= n
		}
		return false
	}
	switch want := p.Value.(type) {
	case bool:
		got, ok := v.(bool)
		return ok && (p.Op == "eq" && got == want || p.Op == "neq" && got != want)
	case string:
		got, ok := v.(string)
		if !ok {
			return false
		}
		switch p.Op {
		case "eq":
			return got == want
		case "neq":
			return got != want
		case "prefix":
			return strings.HasPrefix(got, want)
		case "contains":
			return strings.Contains(got, want)
		}
	}
	return false
}

// Decide hashes only the flag key and stable account ID. Changes to percent,
// properties, order or group membership never reshuffle the allocation.
func (f Flag) Decide(s Subject) Decision {
	d := Decision{Reason: "disabled", Bucket: -1}
	if !f.Enabled {
		return d
	}
	if !s.Valid() {
		d.Reason = "invalid_subject"
		return d
	}
	sum := sha256.Sum256([]byte(f.Key + "\x00" + s.ID))
	d.Bucket = int(binary.BigEndian.Uint32(sum[:]) % 10000)
	d.Reason = "unmatched"
next:
	for i, r := range f.Rules {
		if r.Group != "" && !slices.Contains(s.Groups, r.Group) {
			continue
		}
		for _, c := range r.Conditions {
			if !c.matches(s.Properties) {
				continue next
			}
		}
		d.Rule = i + 1
		d.Enabled = d.Bucket < r.Percent*100
		d.Reason = "outside"
		if d.Enabled {
			d.Reason = "included"
		}
		break
	}
	return d
}
func (c Config) Evaluate(s Subject) map[string]bool {
	results := make(map[string]bool, len(c.Flags))
	for _, f := range c.Flags {
		results[f.Key] = f.Decide(s).Enabled
	}
	return results
}
