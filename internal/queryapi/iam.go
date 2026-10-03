// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"encoding/xml"
	"github.com/gonz0w/bsdcloud-core/internal/identity"
	"net/http"
)

type userMembers struct {
	Members []identity.User `xml:"member"`
}
type roleMembers struct {
	Members []identity.Role `xml:"member"`
}
type keyMembers struct {
	Members []identity.KeyMetadata `xml:"member"`
}
type policyMembers struct {
	Members []string `xml:"member"`
}
type iamResult struct {
	XMLName        xml.Name
	User           *identity.User      `xml:"User,omitempty"`
	Users          *userMembers        `xml:"Users,omitempty"`
	AccessKey      *identity.AccessKey `xml:"AccessKey,omitempty"`
	Keys           *keyMembers         `xml:"AccessKeyMetadata,omitempty"`
	Role           *identity.Role      `xml:"Role,omitempty"`
	Roles          *roleMembers        `xml:"Roles,omitempty"`
	RoleName       string              `xml:"RoleName,omitempty"`
	UserName       string              `xml:"UserName,omitempty"`
	PolicyName     string              `xml:"PolicyName,omitempty"`
	PolicyDocument string              `xml:"PolicyDocument,omitempty"`
	PolicyNames    *policyMembers      `xml:"PolicyNames,omitempty"`
	IsTruncated    *bool               `xml:"IsTruncated,omitempty"`
	Marker         string              `xml:"Marker,omitempty"`
}
type iamResponse struct {
	XMLName   xml.Name
	Namespace string `xml:"xmlns,attr"`
	Result    *iamResult
	Metadata  metadata `xml:"ResponseMetadata"`
}

func (h *Handler) writeIAM(w http.ResponseWriter, id, action string, value identity.Result) {
	response := iamResponse{XMLName: xml.Name{Local: action + "Response"}, Namespace: "https://iam.amazonaws.com/doc/2010-05-08/", Metadata: metadata{id}}
	result := &iamResult{XMLName: xml.Name{Local: action + "Result"}}
	switch action {
	case "CreateUser", "GetUser":
		result.User = value.User
	case "CreateRole", "GetRole":
		result.Role = value.Role
	case "CreateAccessKey":
		result.AccessKey = value.Key
	case "GetRolePolicy":
		result.RoleName, result.PolicyName, result.PolicyDocument = value.RoleName, value.PolicyName, value.PolicyDocument
	case "GetUserPolicy":
		result.UserName, result.PolicyName, result.PolicyDocument = value.UserName, value.PolicyName, value.PolicyDocument
	case "ListRoles":
		result.Roles = &roleMembers{value.Roles}
		result.IsTruncated = &value.IsTruncated
		result.Marker = value.Marker
	case "ListUsers":
		result.Users = &userMembers{value.Users}
		result.IsTruncated = &value.IsTruncated
		result.Marker = value.Marker
	case "ListAccessKeys":
		result.Keys = &keyMembers{value.Keys}
		result.IsTruncated = &value.IsTruncated
		result.Marker = value.Marker
	case "ListUserPolicies", "ListRolePolicies":
		result.PolicyNames = &policyMembers{value.PolicyNames}
		result.IsTruncated = &value.IsTruncated
		result.Marker = value.Marker
	default:
		result = nil
	}
	response.Result = result
	h.writeXML(w, id, 200, response)
}
