// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

// Fixed content expectations for the LC06 foreground PostgreSQL holder only.
// Executable/library sizes and hashes come from the reviewed native admission:
// docs/milestones/M2-bootstrap-control-plane/dependency-native-receipt-2026-10-10.json
// SHA-256: c616324b777220fa1e40d58995d9011e8838492d02b5cc0c3e41edd539bec9df.
// Requested-to-canonical library paths come from normal_preparation.filesystem_libraries:
// docs/testing/M2-catalog-builder-preparation-2026-10-13.json
// SHA-256: 123e3eeb87d4504484dbf5c107770a909468109959b3300c5b6ca3351ea25c97.
//
// These are source pins, never observed-file hashes promoted into expectations.
// The nineteen-library set is the admitted six-tool aggregate, not a claim of
// complete actual postmaster loader, kernel mapping, extension or runtime-file
// coverage. The stopped preparation receipt transfers no live guest custody.
// Independent same-installation source/process/library qualification is required.
// No receipt specifies raw readlink text or library permission bits: path is the
// recorded canonical absolute target, requested the recorded loader-facing name.
// The holder must separately retain/validate aliases, owner/mode/ACL/FS/edges;
// this table grants no symlink, directory, executable or native admission policy.
type fullPGInput struct {
	path, requested, sha string
	bytes                int64
}

var fullPGInputs = []fullPGInput{
	{path: "/usr/local/bin/postgres", requested: "/usr/local/bin/postgres", sha: "5c016d628cdd1c3dcd35ce3ef5f462288e253afcce9d7c2667204c2f35fc0b3d", bytes: 9724848},
	{path: "/lib/libc++.so.1", requested: "/lib/libc++.so.1", sha: "6a7313890db59d32abba032a37d42cc66b93c76d789081c7c2d6322eddbaa0d2", bytes: 1010608},
	{path: "/lib/libc.so.7", requested: "/lib/libc.so.7", sha: "f03522018fd59409ab73cfc79dee207a87aa64cf56f2b3ec2659ccddda99d108", bytes: 2075688},
	{path: "/lib/libcrypto.so.35", requested: "/lib/libcrypto.so.35", sha: "3657f50b377e37b3c2f382e0491d7c6f2baf0e99d059406ab43c53d76bfa7266", bytes: 6288480},
	{path: "/lib/libcxxrt.so.1", requested: "/lib/libcxxrt.so.1", sha: "a0ff512599a163ba61cddf9a841992e189ef577904a7ae7900c4afdad67df5ed", bytes: 105944},
	{path: "/lib/libelf.so.2", requested: "/lib/libelf.so.2", sha: "140dfd94736fe24aff93c342ccf1b04536f11d3e42e4d76fd711bb405dbb029e", bytes: 102328},
	{path: "/lib/libgcc_s.so.1", requested: "/lib/libgcc_s.so.1", sha: "85bc49d2239e51377b66109bbf8fa7485592f96744fb25a5aad7500a989d8526", bytes: 132672},
	{path: "/lib/libm.so.5", requested: "/lib/libm.so.5", sha: "e2e305ba93b76670df4373a7665a0a56daa9e1913715694cdf4d0b5e7becbcfb", bytes: 237384},
	{path: "/lib/libncursesw.so.9", requested: "/lib/libncursesw.so.9", sha: "3e0a17c9aa4b80479ceb51a01cfdfb36676af3cd737929cbe4fd743ecacc38b6", bytes: 220896},
	{path: "/lib/libsys.so.7", requested: "/lib/libsys.so.7", sha: "22c8b6035a5b7c3b91c258ab53b087b0c1b3c9baf800714d591172cd60f3a1e8", bytes: 111392},
	{path: "/lib/libthr.so.3", requested: "/lib/libthr.so.3", sha: "0dec1f746d9415c86dff7d719e6b55208e5e007bc1543ddd17e1e8e810c05537", bytes: 127768},
	{path: "/lib/libtinfow.so.9", requested: "/lib/libtinfow.so.9", sha: "bcb1cb1c4b80e33364070631c0929bcd21a235712b31e2ad22436ec71f2c7588", bytes: 263776},
	{path: "/lib/libz.so.6", requested: "/lib/libz.so.6", sha: "6cff47739a1ba1d179adf0eeb3756c28de135f6b3473d661b3bc1d94a8fa1c35", bytes: 102728},
	{path: "/usr/lib/libexecinfo.so.1", requested: "/usr/lib/libexecinfo.so.1", sha: "0fecec3af8710eb1fa76c16ecc3e61665a041e2cee4194d27af9ee37fd0eec90", bytes: 11680},
	{path: "/usr/lib/libssl.so.35", requested: "/usr/lib/libssl.so.35", sha: "6fbf907ed94cc3d66f03bde6535e2b7862b91f9bf4c7f7c10806afb44a255d5c", bytes: 1050472},
	{path: "/usr/local/lib/libedit.so.0.0.78", requested: "/usr/local/lib/libedit.so.0", sha: "81048da108236920922ffa6d97d570b2928ef25ae5f0c6fedbe33e7237989a9b", bytes: 215592},
	{path: "/usr/local/lib/libicudata.so.76.1", requested: "/usr/local/lib/libicudata.so.76", sha: "56374545411eb3aabf5e118c5adad999c7f21ffc7e631889689019ebfcbff019", bytes: 1520},
	{path: "/usr/local/lib/libicui18n.so.76.1", requested: "/usr/local/lib/libicui18n.so.76", sha: "5c8aed70d25809fb28dcf3b5667aa3bd6debeb7c2d8b439cfd7dda36fea0b000", bytes: 3689600},
	{path: "/usr/local/lib/libicuuc.so.76.1", requested: "/usr/local/lib/libicuuc.so.76", sha: "65451b0b045452788c5961a3d224a85e902a705f12c6a872907714ad35e681b9", bytes: 2217576},
	{path: "/usr/local/lib/libpq.so.5", requested: "/usr/local/lib/libpq.so.5", sha: "98203d0d7a807ff4a12337e9f626770a70d417cafd55a7d4584cc979a224fdd0", bytes: 373968},
}

// Exact leaf names only. In particular, a prefix, ancestor or caller-selected
// canonical path cannot enlarge this private content-opening allowlist.
func fullPGContentPath(path string) bool {
	for _, input := range fullPGInputs {
		if path == input.path || path == input.requested {
			return true
		}
	}
	return false
}
