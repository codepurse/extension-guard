package policy

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
)

// The encoder keeps shared property-list values intact when browser policies
// are edited. The decoder accepts the XML emitted by macOS plutil.
const maxPlistDepth = 64

type plistReal float64
type plistDate string
type plistData string

const plistHeader = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
`

// encodePlist renders a dictionary as an XML property list.
//
// Keys are written sorted, at every depth. That is not for tidiness: the writer
// decides whether a file needs rewriting by comparing bytes, and a map that
// encoded in a different order each time would rewrite every policy file on
// every cycle - which the tamper watcher would then report as tampering.
func encodePlist(doc map[string]any) ([]byte, error) {
	var b bytes.Buffer
	b.WriteString(plistHeader)
	if err := encodePlistValue(&b, doc, 0); err != nil {
		return nil, err
	}
	b.WriteString("</plist>\n")
	return b.Bytes(), nil
}

// encodePlistValue writes one value using the property list’s original type.
func encodePlistValue(b *bytes.Buffer, v any, depth int) error {
	if depth > maxPlistDepth {
		return fmt.Errorf("property list exceeds %d levels", maxPlistDepth)
	}
	indent := strings.Repeat("\t", depth)
	switch val := v.(type) {
	case map[string]any:
		if len(val) == 0 {
			b.WriteString(indent + "<dict/>\n")
			return nil
		}
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(indent + "<dict>\n")
		for _, k := range keys {
			b.WriteString(indent + "\t<key>" + xmlText(k) + "</key>\n")
			if err := encodePlistValue(b, val[k], depth+1); err != nil {
				return fmt.Errorf("%s: %w", k, err)
			}
		}
		b.WriteString(indent + "</dict>\n")
	case []any:
		if len(val) == 0 {
			b.WriteString(indent + "<array/>\n")
			return nil
		}
		b.WriteString(indent + "<array>\n")
		for _, item := range val {
			if err := encodePlistValue(b, item, depth+1); err != nil {
				return err
			}
		}
		b.WriteString(indent + "</array>\n")
	case []string:
		items := make([]any, len(val))
		for i, s := range val {
			items[i] = s
		}
		return encodePlistValue(b, items, depth)
	case string:
		b.WriteString(indent + "<string>" + xmlText(val) + "</string>\n")
	case bool:
		if val {
			b.WriteString(indent + "<true/>\n")
		} else {
			b.WriteString(indent + "<false/>\n")
		}
	case int:
		b.WriteString(indent + "<integer>" + strconv.Itoa(val) + "</integer>\n")
	case int64:
		b.WriteString(indent + "<integer>" + strconv.FormatInt(val, 10) + "</integer>\n")
	case plistReal:
		b.WriteString(indent + "<real>" + strconv.FormatFloat(float64(val), 'g', -1, 64) + "</real>\n")
	case plistDate:
		b.WriteString(indent + "<date>" + xmlText(string(val)) + "</date>\n")
	case plistData:
		b.WriteString(indent + "<data>" + xmlText(string(val)) + "</data>\n")
	case float64:
		// A whole number stays an integer. A policy that is an enumeration - which
		// is every numeric one the guard writes - is rejected by the browser when it
		// arrives as a real, and a value that has been through a JSON round trip
		// arrives here as a float64 whatever it started as.
		if val == math.Trunc(val) && math.Abs(val) < 1<<53 {
			b.WriteString(indent + "<integer>" + strconv.FormatInt(int64(val), 10) + "</integer>\n")
		} else {
			b.WriteString(indent + "<real>" + strconv.FormatFloat(val, 'g', -1, 64) + "</real>\n")
		}
	default:
		return fmt.Errorf("cannot write a %T into a property list", v)
	}
	return nil
}

// xmlText escapes text for use inside an XML element.
func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// decodePlist parses an XML property list whose root is a dictionary.
//
// Only the XML form. A file on disk may be in the binary one - cfprefsd writes
// that whenever something goes through `defaults` - so the macOS reader converts
// with plutil first (see readPrefs) and this never sees it.
func decodePlist(data []byte) (map[string]any, error) {
	return decodePlistWith(data, false)
}

// decodePlistLenient accepts unfamiliar scalar values for read-only metadata.
// Its output is used only to identify application bundles.
func decodePlistLenient(data []byte) (map[string]any, error) {
	return decodePlistWith(data, true)
}

// decodePlistWith reads exactly one dictionary inside the plist wrapper.
func decodePlistWith(data []byte, lenient bool) (map[string]any, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("no <plist> element: %w", err)
		}
		if start, ok := tok.(xml.StartElement); ok {
			if start.Name.Local != "plist" {
				return nil, fmt.Errorf("root element is <%s>, not <plist>", start.Name.Local)
			}
			break
		}
	}
	root, err := decodePlistNext(dec, lenient, 0)
	if err != nil {
		return nil, err
	}
	doc, ok := root.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("root of the property list is not a dictionary")
	}
	if _, err := decodePlistNext(dec, lenient, 0); err != errPlistEnd {
		return nil, fmt.Errorf("expected closing </plist> after its dictionary")
	}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return doc, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.Comment:
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return nil, fmt.Errorf("text after </plist>")
			}
		default:
			return nil, fmt.Errorf("unexpected content after </plist>")
		}
	}
}

// errPlistEnd marks the closing tag of the container being read.
var errPlistEnd = fmt.Errorf("end of container")

// decodePlistNext reads the next value, or errPlistEnd at a closing tag.
func decodePlistNext(dec *xml.Decoder, lenient bool, depth int) (any, error) {
	for {
		tok, err := dec.Token()
		if err != nil {
			if err == io.EOF {
				return nil, fmt.Errorf("property list ends early")
			}
			return nil, err
		}
		switch t := tok.(type) {
		case xml.EndElement:
			return nil, errPlistEnd
		case xml.StartElement:
			return decodePlistElement(dec, t, lenient, depth)
		case xml.CharData:
			if len(bytes.TrimSpace(t)) != 0 {
				return nil, fmt.Errorf("unexpected text between property-list values")
			}
		}
	}
}

// decodePlistElement reads a scalar or descends into a bounded container.
func decodePlistElement(dec *xml.Decoder, start xml.StartElement, lenient bool, depth int) (any, error) {
	if depth > maxPlistDepth {
		return nil, fmt.Errorf("property list exceeds %d levels", maxPlistDepth)
	}
	switch start.Name.Local {
	case "dict":
		out := map[string]any{}
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, fmt.Errorf("unterminated <dict>: %w", err)
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return out, nil
			case xml.StartElement:
				if t.Name.Local != "key" {
					return nil, fmt.Errorf("<%s> where a <key> belongs", t.Name.Local)
				}
				key, err := plistText(dec)
				if err != nil {
					return nil, err
				}
				val, err := decodePlistNext(dec, lenient, depth+1)
				if err != nil {
					return nil, fmt.Errorf("key %q has no value: %w", key, err)
				}
				if _, exists := out[key]; exists {
					return nil, fmt.Errorf("duplicate property-list key %q", key)
				}
				out[key] = val
			case xml.CharData:
				if len(bytes.TrimSpace(t)) != 0 {
					return nil, fmt.Errorf("unexpected text in property-list dictionary")
				}
			}
		}
	case "array":
		out := []any{}
		for {
			val, err := decodePlistNext(dec, lenient, depth+1)
			if err == errPlistEnd {
				return out, nil
			}
			if err != nil {
				return nil, err
			}
			out = append(out, val)
		}
	case "string":
		return plistText(dec)
	case "true", "false":
		text, err := plistText(dec)
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(text) != "" {
			return nil, fmt.Errorf("unexpected text inside <%s>", start.Name.Local)
		}
		return start.Name.Local == "true", nil
	case "integer":
		s, err := plistText(dec)
		if err != nil {
			return nil, err
		}
		n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("bad <integer> %q", s)
		}
		return n, nil
	case "real":
		s, err := plistText(dec)
		if err != nil {
			return nil, err
		}
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil {
			return nil, fmt.Errorf("bad <real> %q", s)
		}
		return plistReal(f), nil
	case "date":
		s, err := plistText(dec)
		return plistDate(s), err
	case "data":
		s, err := plistText(dec)
		return plistData(s), err
	}
	if lenient {
		return plistText(dec)
	}
	return nil, fmt.Errorf("property list holds a <%s>, which the guard cannot rewrite", start.Name.Local)
}

// plistText reads character data up to the closing tag of the current element.
func plistText(dec *xml.Decoder) (string, error) {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return b.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("<%s> inside a text value", t.Name.Local)
		}
	}
}
