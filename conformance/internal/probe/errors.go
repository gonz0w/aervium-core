// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"bytes"
	"encoding/hex"
	"encoding/xml"
	"io"
	"strings"
)

func queryNamespace(service string) string {
	switch service {
	case "iam":
		return "https://iam.amazonaws.com/doc/2010-05-08/"
	case "sts":
		return "https://sts.amazonaws.com/doc/2011-06-15/"
	default:
		return ""
	}
}

func validRequestID(id string) bool {
	if len(id) != 32 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil
}

func validXMLDeclaration(data []byte) bool {
	if len(data) > 256 || bytes.ContainsAny(data, "&<>") {
		return false
	}
	decoder := xml.NewDecoder(strings.NewReader("<declaration " + string(data) + "/>"))
	token, err := decoder.Token()
	start, ok := token.(xml.StartElement)
	if err != nil || !ok || start.Name != (xml.Name{Local: "declaration"}) || len(start.Attr) < 1 || len(start.Attr) > 3 {
		return false
	}
	for i, attribute := range start.Attr {
		if attribute.Name.Space != "" {
			return false
		}
		switch attribute.Name.Local {
		case "version":
			if i != 0 || attribute.Value != "1.0" {
				return false
			}
		case "encoding":
			if i != 1 || !strings.EqualFold(attribute.Value, "UTF-8") {
				return false
			}
		case "standalone":
			if i != 1 && (i != 2 || start.Attr[1].Name.Local != "encoding") || attribute.Value != "yes" && attribute.Value != "no" {
				return false
			}
		default:
			return false
		}
	}
	if start.Attr[0].Name.Local != "version" {
		return false
	}
	token, err = decoder.Token()
	end, ok := token.(xml.EndElement)
	if err != nil || !ok || end.Name != start.Name {
		return false
	}
	_, err = decoder.Token()
	return err == io.EOF
}

// queryErrorEnvelope verifies the bounded developer wire contract independently
// of SDK decoding. Response text and generated request IDs remain in memory.
func queryErrorEnvelope(data []byte, service string, status int, code, id string) bool {
	namespace := queryNamespace(service)
	if namespace == "" || status < 400 || status > 599 || code == "" || !validRequestID(id) || len(data) > 64<<10 {
		return false
	}
	paths := map[string]bool{
		"ErrorResponse": true, "ErrorResponse/Error": true,
		"ErrorResponse/RequestId": true, "ErrorResponse/Error/Type": true,
		"ErrorResponse/Error/Code": true, "ErrorResponse/Error/Message": true,
	}
	seen := make(map[string]bool)
	values := make(map[string]string)
	var stack []string
	declared := false
	decoder := xml.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false
		}
		switch value := token.(type) {
		case xml.StartElement:
			if value.Name.Space != namespace || len(stack) >= 3 {
				return false
			}
			attributes := make(map[xml.Name]bool)
			for _, attribute := range value.Attr {
				if attributes[attribute.Name] || attribute.Name.Space != "xmlns" && (attribute.Name.Space != "" || attribute.Name.Local != "xmlns") {
					return false
				}
				attributes[attribute.Name] = true
			}
			stack = append(stack, value.Name.Local)
			path := strings.Join(stack, "/")
			if !paths[path] || seen[path] {
				return false
			}
			seen[path] = true
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1] != value.Name.Local || value.Name.Space != namespace {
				return false
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			path := strings.Join(stack, "/")
			if path == "ErrorResponse/RequestId" || strings.HasPrefix(path, "ErrorResponse/Error/") {
				values[path] += string(value)
			} else if strings.TrimSpace(string(value)) != "" {
				return false
			}
		case xml.ProcInst:
			if value.Target != "xml" || len(seen) != 0 || declared || !bytes.HasPrefix(data, []byte("<?xml")) || !validXMLDeclaration(value.Inst) {
				return false
			}
			declared = true
		case xml.Comment:
			// Comments do not create or replace modeled fields.
		default:
			return false
		}
	}
	typeName := "Sender"
	if status >= 500 {
		typeName = "Receiver"
	}
	message := values["ErrorResponse/Error/Message"]
	return len(stack) == 0 && len(seen) == len(paths) && values["ErrorResponse/Error/Type"] == typeName &&
		values["ErrorResponse/Error/Code"] == code && values["ErrorResponse/RequestId"] == id &&
		len(message) <= 1024 && strings.TrimSpace(message) != ""
}
