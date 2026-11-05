// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"errors"
	"strings"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"
)

// errorCode checks the decoded SDK error and its retained public HTTP response.
// These statuses describe the developer contract, not observed AWS behavior.
func errorCode(err error, want string) bool {
	status := 0
	switch want {
	case "ValidationError", "MalformedPolicyDocument":
		status = 400
	case "AccessDenied", "UnrecognizedClientException", "SignatureDoesNotMatch":
		status = 403
	case "NoSuchEntity":
		status = 404
	case "EntityAlreadyExists", "DeleteConflict", "LimitExceeded":
		status = 409
	default:
		return false
	}
	var response *awshttp.ResponseError
	if !errors.As(err, &response) || response == nil || response.ResponseError == nil ||
		response.Response == nil || response.Response.Response == nil {
		return false
	}
	var api smithy.APIError
	if !errors.As(err, &api) || api.ErrorCode() != want || strings.TrimSpace(api.ErrorMessage()) == "" || len(api.ErrorMessage()) > 1024 {
		return false
	}
	// The pinned SDK leaves generic Query errors at FaultUnknown; modeled
	// sender errors report FaultClient. Neither may become a server fault.
	if api.ErrorFault() != smithy.FaultClient && api.ErrorFault() != smithy.FaultUnknown {
		return false
	}
	id := response.ServiceRequestID()
	header := response.Response.Header.Values("X-Amzn-Requestid")
	return response.HTTPStatusCode() == status && validRequestID(id) && len(header) == 1 && header[0] == id
}
