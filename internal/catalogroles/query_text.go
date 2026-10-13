// SPDX-License-Identifier: BSD-3-Clause

package catalogroles

// QueryText supplies the four immutable, embedded qualification queries to the
// private worker adapter. It is not an arbitrary SQL or product query API.
func QueryText(index int) (string, bool) {
	queries := [...]string{contextQuery, rolesQuery, membershipsQuery, settingsQuery}
	if index < 0 || index >= len(queries) {
		return "", false
	}
	return queries[index], true
}
