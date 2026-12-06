package internal

import (
	"encoding/json"
	"strings"
)

// Read only top-level state outputs. Keep the line-based scan for credential
// signatures and assignments elsewhere in the state.
func scanTFOutputs(text, profile string, add func(int, match), remember func(string)) bool {
	if !json.Valid([]byte(text)) || !strings.HasPrefix(strings.TrimSpace(text), "{") {
		return false
	}
	complete := true
	eachJSONField(text, func(field string, raw json.RawMessage, start int) {
		if field != "outputs" || string(raw) == "null" {
			return
		}
		if raw[0] != '{' {
			complete = false
			return
		}
		line, offset := 1, 0
		eachJSONField(string(raw), func(key string, output json.RawMessage, outputStart int) {
			var entry struct {
				Value     json.RawMessage
				Sensitive bool
			}
			if output[0] != '{' || json.Unmarshal(output, &entry) != nil || len(entry.Value) == 0 {
				complete = false
				return
			}
			r, classified := classify(key, profile)
			if !classified {
				if !entry.Sensitive {
					return
				}
				r = tfSensitive
			}
			serialized := string(entry.Value)
			var value any
			decoder := json.NewDecoder(strings.NewReader(serialized))
			decoder.UseNumber()
			if decoder.Decode(&value) != nil || value == nil {
				return
			}
			if decoded, ok := value.(string); ok {
				if !entry.Sensitive && placeholder(decoded) {
					return
				}
				remember(decoded)
				remember(serialized[1 : len(serialized)-1])
				// A provider signature already produces a more specific finding in the line scan.
				for _, sig := range signatures {
					if sig.re.MatchString(serialized) {
						return
					}
				}
			} else {
				rememberTerraformValues(value, remember)
			}
			position := start + outputStart
			if valueStart := jsonFieldOffset(output, "value"); valueStart >= 0 {
				position += valueStart
			}
			line += strings.Count(text[offset:position], "\n")
			offset = position
			add(line, match{rule: r, key: key})
		})
	})
	return complete
}

// eachJSONField walks a validated JSON object in source order. The offset is
// the first byte of the field's value, relative to the object.
func eachJSONField(object string, visit func(string, json.RawMessage, int)) {
	decoder := json.NewDecoder(strings.NewReader(object))
	_, _ = decoder.Token()
	for decoder.More() {
		key, _ := decoder.Token()
		var value json.RawMessage
		_ = decoder.Decode(&value)
		visit(key.(string), value, int(decoder.InputOffset())-len(value))
	}
}

func jsonFieldOffset(object json.RawMessage, wanted string) int {
	start := -1
	eachJSONField(string(object), func(field string, _ json.RawMessage, offset int) {
		if field == wanted {
			start = offset
		}
	})
	return start
}

func rememberTerraformValues(value any, remember func(string)) {
	switch value := value.(type) {
	case string:
		remember(value)
	case json.Number:
		remember(value.String())
	case []any:
		for _, element := range value {
			rememberTerraformValues(element, remember)
		}
	case map[string]any:
		for _, element := range value {
			rememberTerraformValues(element, remember)
		}
	}
}
