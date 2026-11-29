// SPDX-License-Identifier: BSD-3-Clause
package databaseworker

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gonz0w/aervium-core/internal/catalogwire"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

func backendFixture(t *testing.T) databasePlan {
	t.Helper()
	c, e := durableconfig.Parse([]byte(`{"format":"aervium-durable-config","version":1,"account_id":"111111111111","owners":{"writer_uid":20001,"migrator_uid":20002,"postgres_uid":770,"operator_gid":20003,"socket_gid":20004},"database":{"name":"aervium_lab","socket_dir":"/var/run/aervium-pg","port":55432,"data_dir":"/var/db/aervium-pg"},"paths":{"control_dir":"/usr/local/etc/aervium-control","state_dir":"/var/db/aervium-state","key_file":"/usr/local/etc/aervium-keys/ring-v1.json","backup_dir":"/var/backups/aervium","export_dir":"/var/log/aervium-export","profile_dir":"/var/db/aervium-profiles"},"listen":{"iam_port":18443,"sts_port":18444}}`))
	if e != nil {
		t.Fatal("fixture config")
	}
	v, e := c.Values()
	if e != nil {
		t.Fatal(e)
	}
	return databasePlan{values: v, peer: "aervium", initial: localidentity.Credentials{RealUID: 20001, EffectiveUID: 20001, SavedUID: 20001, RealGID: 20001, EffectiveGID: 20001, SavedGID: 20001, Groups: []uint32{20001, 20003, 20004}}}
}

func TestBackendPlanBindsFixedRoutesAndOwnedGroups(t *testing.T) {
	p := backendFixture(t)
	engine := newDatabaseConnection(p).(*pgxDatabase)
	p.initial.Groups[0] = 9
	if !backendPlanValid(engine.plan) || engine.role() != "aervium_runtime" || engine.address() != "/var/run/aervium-pg/.s.PGSQL.55432" || engine.plan.initial.Groups[0] != 20001 {
		t.Fatal("fixed writer binding or owned groups")
	}
	for _, peer := range []string{"aervium.svc", strings.Repeat("a", 32)} {
		q := engine.plan
		q.peer = peer
		if !backendPlanValid(q) {
			t.Fatal("admitted peer refused", peer)
		}
	}
	admin := engine.plan
	admin.administrator = true
	admin.installer = InstallerBinding{SystemIdentifier: 88776655, ListenerPID: 49152}
	admin.peer = "root"
	admin.initial = localidentity.Credentials{Groups: []uint32{0}}
	if !backendPlanValid(admin) || newDatabaseConnection(admin).(*pgxDatabase).role() != "postgres" {
		t.Fatal("fixed installer binding")
	}
	for _, mutate := range []func(*databasePlan){
		func(q *databasePlan) { q.peer = "runtime' user=postgres" }, func(q *databasePlan) { q.peer = strings.Repeat("a", 33) },
		func(q *databasePlan) { q.administrator = true }, func(q *databasePlan) { q.initial.Tainted = true },
		func(q *databasePlan) { q.values.Database.SocketDir = "/socket host=attacker" }, func(q *databasePlan) { q.values.Database.Name = "db'" },
		func(q *databasePlan) { q.values.Database.Port = 0 }, func(q *databasePlan) { q.values.Paths.KeyFile = q.values.Database.DataDir + "/ring" },
	} {
		q := engine.plan
		mutate(&q)
		if backendPlanValid(q) {
			t.Fatal("malformed or retargeted plan admitted")
		}
	}
}

func TestBackendExactEnvironmentAndOriginalDeadline(t *testing.T) {
	d := time.Now().Add(30 * time.Second)
	env := []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", DeadlineEnvironment + "=" + strconv.FormatInt(d.UnixNano(), 10)}
	if !backendEnvironment(env, d) {
		t.Fatal("exact private environment refused")
	}
	for _, extra := range []string{"HOME=", "USER=writer", "PGHOST=", "PGSERVICEFILE=/tmp/unused", "PATH=/bin"} {
		bad := append(append([]string{}, env...), extra)
		if backendEnvironment(bad, d) {
			t.Fatal("ambient configuration admitted", extra)
		}
	}
	for _, mutate := range []func([]string){func(e []string) { e[0] = "PATH=/bin" }, func(e []string) { e[1] = "LANG=en_US" }, func(e []string) { e[2] = e[1] }, func(e []string) { e[3] = DeadlineEnvironment + "=01" }} {
		bad := append([]string{}, env...)
		mutate(bad)
		if backendEnvironment(bad, d) {
			t.Fatal("noncanonical environment admitted")
		}
	}
	if backendEnvironment(env, d.Add(time.Nanosecond)) {
		t.Fatal("deadline override admitted")
	}
}

// Run this parser-only case separately with exactly the four private keys.
// It never calls ConnectConfig, a native credential/peer check, or a valid dial.
// Ambient test runs explicitly skip this positive branch instead of mutating
// the process environment around other tests or claiming parser coverage.
func TestBackendDriverConfigOnly(t *testing.T) {
	d, e := entryDeadline(os.Environ())
	if e != nil {
		t.Skip("positive parser test requires exact private test-process environment")
	}
	p := newDatabaseConnection(backendFixture(t)).(*pgxDatabase)
	p.deadline = d
	ctx, cancel := context.WithDeadline(context.Background(), d)
	defer cancel()
	cfg, e := p.driverConfig(ctx)
	if e != nil || cfg == nil {
		t.Fatal("private parser refused fixed configuration")
	}
	if cfg.Host != "/var/run/aervium-pg" || cfg.Port != 55432 || cfg.Database != "aervium_lab" || cfg.User != "aervium_runtime" || cfg.Password != "" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 || cfg.RequireAuth != "none" || cfg.StatementCacheCapacity != 0 || cfg.DescriptionCacheCapacity != 0 {
		t.Fatal("fixed route or credential policy changed")
	}
	if len(cfg.RuntimeParams) != 9 || cfg.RuntimeParams["default_transaction_read_only"] != "on" || cfg.RuntimeParams["statement_timeout"] != "5000ms" || cfg.RuntimeParams["search_path"] != "pg_catalog" {
		t.Fatal("runtime settings changed")
	}
	if cfg.AfterConnect != nil || cfg.AfterNetConnect != nil || cfg.ValidateConnect != nil || cfg.OnNotice != nil || cfg.OnNotification != nil || cfg.OnPgError != nil || cfg.OAuthTokenProvider != nil || cfg.Tracer != nil {
		t.Fatal("unexpected callback")
	}
	if addresses, e := cfg.LookupFunc(ctx, "unrelated.invalid"); e != errDatabaseAdmission || addresses != nil {
		t.Fatal("DNS fallback admitted")
	}
	if c, e := cfg.DialFunc(ctx, "tcp", "unrelated.invalid:5432"); e != errDatabaseAdmission || c != nil || p.transport != nil {
		t.Fatal("wrong route reached native/socket operations")
	}
}

func TestBackendCheckedTimeoutSQLAndBudget(t *testing.T) {
	for _, n := range []int64{1, 999, 4999, 5000} {
		sql, e := backendTimeoutSQL(n)
		want := "SET statement_timeout = '" + strconv.FormatInt(n, 10) + "ms'; SET lock_timeout = '" + strconv.FormatInt(n, 10) + "ms';"
		if e != nil || sql != want {
			t.Fatal("checked fixed SET SQL")
		}
	}
	for _, n := range []int64{-1, 0, 5001, 1 << 62} {
		if sql, e := backendTimeoutSQL(n); e != errDatabaseAdmission || sql != "" {
			t.Fatal("out-of-range timeout entered SQL")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if n, e := backendRemainingMilliseconds(ctx); e != nil || n != 5000 {
		t.Fatal("attempt cap")
	}
	short, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if n, e := backendRemainingMilliseconds(short); e != nil || n < 1 || n > 1000 {
		t.Fatal("remaining original budget")
	}
	canceled, done := context.WithCancel(context.Background())
	done()
	if _, e := backendRemainingMilliseconds(canceled); e != errDatabaseAdmission {
		t.Fatal("expired budget renewed")
	}
}

func TestBackendCompiledQueryEnvelopesFitFiniteSendBudget(t *testing.T) {
	if MaxChecks != 64 || databaseSendBytes != 540672 {
		t.Fatal("finite source-profile accounting changed")
	}
	settings, e := backendTimeoutSQL(5000)
	if e != nil {
		t.Fatal(e)
	}
	// Independent worst-case literal expansion: the admitted names contain no
	// quotes/backslashes, and these are their exact maximum lengths. Each simple
	// Query contributes its kind/length header plus final NUL (six bytes).
	expanded := strings.NewReplacer("$1", "'aervium_runtime'", "$2", "'peer:"+strings.Repeat("a", 32)+"'", "$3", "'"+strings.Repeat("a", 63)+"'", "$4", "false").Replace(databaseIdentitySQL)
	for _, sql := range []string{expanded, databaseLockSQL, databaseHeldSQL, databaseUnlockSQL} {
		if len(settings)+len(sql)+12 > 4096 {
			t.Fatal("compiled SET/query envelope exceeds one accounted slot")
		}
	}
	raw := &backendFakeConn{}
	tr := &databaseTransport{raw: raw}
	if n, e := tr.Write(make([]byte, databaseSendBytes)); n != databaseSendBytes || e != nil {
		t.Fatal("exact finite send cap refused")
	}
	if n, e := tr.Write([]byte{0}); n != 0 || e != errDatabaseAdmission {
		t.Fatal("extra send byte admitted")
	}
	if tr.Close() != nil {
		t.Fatal("fake transport cleanup")
	}
}

func TestBackendDeniedDialIsTerminalBeforeNativeOrNetwork(t *testing.T) {
	p := newDatabaseConnection(backendFixture(t)).(*pgxDatabase)
	if c, e := p.dial(context.Background(), "tcp", "unrelated.invalid:5432"); c != nil || e != errDatabaseAdmission || !p.dialUsed || p.transport != nil {
		t.Fatal("wrong route reached a socket")
	}
	if c, e := p.dial(context.Background(), "unix", p.address()); c != nil || e != errDatabaseAdmission || p.transport != nil {
		t.Fatal("denied initial callback admitted a successor")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if p.close(context.Background()) != nil {
				t.Error("effect-free holder cleanup")
			}
		})
	}
	wg.Wait()
	if p.check(context.Background()) != errDatabaseAdmission {
		t.Fatal("closed holder admitted check")
	}
}

func backendPacket(kind byte, b []byte) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(b)+4)), b...)
}
func backendDescription() []byte {
	b := []byte{0, 1, 'o', 'k', 0}
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint32(b, 16)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = binary.BigEndian.AppendUint32(b, 0xffffffff)
	return backendPacket('T', binary.BigEndian.AppendUint16(b, 0))
}
func backendReply(v byte) []byte {
	b := backendDescription()
	b = append(b, backendPacket('D', []byte{0, 1, 0, 0, 0, 1, v})...)
	b = append(b, backendPacket('C', []byte("SELECT 1\x00"))...)
	return append(b, backendPacket('Z', []byte{'I'})...)
}

func TestBackendFrameBooleanOracle(t *testing.T) {
	for _, value := range []byte{'t', 'f'} {
		b := backendReply(value)
		r := &databaseFrames{source: bytes.NewReader(b), auth: true, key: true, done: true}
		if !r.begin() {
			t.Fatal("query begin")
		}
		got := make([]byte, len(b))
		if _, e := io.ReadFull(r, got); e != nil || !bytes.Equal(got, b) || !r.complete() {
			t.Fatal("literal one-boolean reply refused")
		}
	}
	startup := append(backendPacket('R', []byte{0, 0, 0, 0}), backendPacket('K', []byte{0, 0, 0, 7, 1, 2, 3, 4})...)
	startup = append(startup, backendPacket('Z', []byte{'I'})...)
	r := &databaseFrames{source: bytes.NewReader(startup)}
	if _, e := io.ReadFull(r, make([]byte, len(startup))); e != nil || !r.complete() {
		t.Fatal("literal authentication-ok sequence refused")
	}
}

func TestBackendFrameSettingsOracle(t *testing.T) {
	b := append(backendPacket('C', []byte("SET\x00")), backendPacket('C', []byte("SET\x00"))...)
	b = append(b, backendPacket('Z', []byte{'I'})...)
	r := &databaseFrames{source: bytes.NewReader(b), auth: true, key: true, done: true}
	if !r.beginSettings() {
		t.Fatal("settings phase")
	}
	got := make([]byte, len(b))
	if _, e := io.ReadFull(r, got); e != nil || !bytes.Equal(got, b) || !r.complete() {
		t.Fatal("exact two SET tags/I refused")
	}
	for _, bad := range [][]byte{
		append(backendPacket('C', []byte("SET\x00")), backendPacket('Z', []byte{'I'})...),
		append(backendPacket('C', []byte("SELECT 1\x00")), backendPacket('Z', []byte{'I'})...),
		append(b[:len(b)-6], backendPacket('Z', []byte{'T'})...), backendDescription(),
	} {
		r := &databaseFrames{source: bytes.NewReader(bad), auth: true, key: true, done: true}
		r.beginSettings()
		if _, e := io.ReadAll(r); e != errDatabaseAdmission || r.complete() {
			t.Fatal("wrong settings result admitted")
		}
	}
}

func TestBackendFrameRefusalsBeforeDecoder(t *testing.T) {
	duplicate := append(backendDescription(), backendPacket('D', []byte{0, 1, 0, 0, 0, 1, 't'})...)
	duplicate = append(duplicate, backendPacket('D', []byte{0, 1, 0, 0, 0, 1, 't'})...)
	for _, b := range [][]byte{
		backendPacket('T', []byte{255, 255}), backendPacket('D', []byte{255, 255}),
		append(backendDescription(), backendPacket('D', []byte{0, 1, 255, 255, 255, 255})...),
		append(backendDescription(), backendPacket('D', []byte{0, 1, 0, 0, 0, 1, '1'})...),
		duplicate, backendPacket('E', []byte("untrusted raw SQL error\x00")),
		backendPacket('Z', []byte{'T'}), backendPacket('C', []byte("SELECT 0\x00")),
	} {
		r := &databaseFrames{source: bytes.NewReader(b), auth: true, key: true, done: true}
		if !r.begin() {
			t.Fatal("query setup")
		}
		_, e := io.ReadAll(r)
		if e != errDatabaseAdmission || r.complete() {
			t.Fatal("malformed wire admitted")
		}
	}
	oversize := binary.BigEndian.AppendUint32([]byte{'D'}, uint32(catalogwire.BodyBytes+5))
	oversize = append(oversize, 1, 2, 3)
	source := bytes.NewReader(oversize)
	r := &databaseFrames{source: source, auth: true, key: true, done: true}
	r.begin()
	if _, e := r.Read(make([]byte, 1)); e != errDatabaseAdmission || source.Len() != 3 {
		t.Fatal("oversize body read before refusal")
	}
}

// These fake methods record time and counts only. No socket/child/native call,
// database protocol engine, credential generation or real driver is executed.
type backendFakeConn struct {
	mu       sync.Mutex
	deadline time.Time
	closes   int
}

func (f *backendFakeConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (f *backendFakeConn) Write(b []byte) (int, error) { return len(b), nil }
func (f *backendFakeConn) Close() error                { f.mu.Lock(); defer f.mu.Unlock(); f.closes++; return nil }
func (*backendFakeConn) LocalAddr() net.Addr           { return nil }
func (*backendFakeConn) RemoteAddr() net.Addr          { return nil }
func (f *backendFakeConn) SetDeadline(d time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.deadline = d
	return nil
}
func (f *backendFakeConn) SetReadDeadline(d time.Time) error  { return f.SetDeadline(d) }
func (f *backendFakeConn) SetWriteDeadline(d time.Time) error { return f.SetDeadline(d) }

func TestBackendTransportPreservesOriginalIdleCeiling(t *testing.T) {
	ceiling := time.Now().Add(40 * time.Second)
	raw := &backendFakeConn{}
	tr := &databaseTransport{raw: raw, ceiling: ceiling, limit: ceiling}
	first, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	d, _ := first.Deadline()
	if !tr.begin(first) || !raw.deadline.Equal(d) {
		t.Fatal("finite operation deadline")
	}
	if !tr.idle() || !raw.deadline.Equal(ceiling) {
		t.Fatal("old query deadline remained during idle hold")
	}
	if tr.SetDeadline(ceiling.Add(time.Hour)) != nil || !raw.deadline.Equal(ceiling) {
		t.Fatal("driver cleanup extended original deadline")
	}
	next, cancelNext := context.WithTimeout(context.Background(), time.Second)
	defer cancelNext()
	nextD, _ := next.Deadline()
	if !tr.begin(next) || !raw.deadline.Equal(nextD) {
		t.Fatal("next operation cap")
	}
	firstClose, secondClose := tr.Close(), tr.Close()
	if firstClose != nil || secondClose != nil || raw.closes != 1 || tr.idle() {
		t.Fatal("original close join/terminal state")
	}
}

func TestBackendInstallerNativePeerAndQueryBounds(t *testing.T) {
	var peer [88]byte
	binary.LittleEndian.PutUint32(peer[4:8], 770)
	binary.LittleEndian.PutUint16(peer[8:10], 1)
	binary.LittleEndian.PutUint32(peer[12:16], 770)
	binary.LittleEndian.PutUint32(peer[80:84], 49152)
	if !databasePeerMatches(peer[:], 770, 49152) || !databasePeerMatches(peer[:], 770, 0) {
		t.Fatal("literal peer shape refused")
	}
	for _, pid := range []uint32{1, 49151, 49153, 2147483648} {
		if databasePeerMatches(peer[:], 770, pid) {
			t.Fatal("foreign listener PID accepted")
		}
	}
	if databasePeerMatches(peer[:], 771, 49152) {
		t.Fatal("foreign listener UID accepted")
	}
	admin := backendFixture(t)
	admin.administrator = true
	admin.peer = "root"
	admin.initial = localidentity.Credentials{Groups: []uint32{0}}
	admin.installer = InstallerBinding{SystemIdentifier: ^uint64(0), ListenerPID: 49152}
	if !backendPlanValid(admin) {
		t.Fatal("bound root metadata refused")
	}
	for _, bad := range []InstallerBinding{{}, {SystemIdentifier: 1}, {ListenerPID: 1}} {
		q := admin
		q.installer = bad
		if backendPlanValid(q) {
			t.Fatal("missing installer native binding accepted")
		}
	}
	writer := backendFixture(t)
	writer.installer = admin.installer
	if backendPlanValid(writer) {
		t.Fatal("installer metadata accepted for writer")
	}
	// Config grammar excludes quotes/backslashes in these paths. Literal maximum
	// lengths independently bound actual simple-protocol parameter substitution.
	data := "/" + strings.Repeat("a", 250) + "/" + strings.Repeat("b", 250) + "/" + strings.Repeat("c", 250) + "/" + strings.Repeat("d", 255)
	socket := "/" + strings.Repeat("s", 79)
	sql := strings.NewReplacer("$1", "'postgres'", "$2", "'peer:root'", "$3", "'"+strings.Repeat("d", 63)+"'", "$4", "true", "$5", "'"+data+"'", "$6", "'"+socket+"'", "$7", "'18446744073709551615'", "$8", "'65535'").Replace(databaseInstallerIdentitySQL)
	if len(data) != 1009 || len(socket) != 80 || len(sql)+6+128 > 4096 {
		t.Fatal("root fixed query exceeded original per-query envelope", len(sql))
	}
	for _, field := range []string{"pg_catalog.pg_control_system()", "current_setting('data_directory')", "current_setting('unix_socket_directories')", "current_setting('hba_file')", "current_setting('ident_file')", "18446744073709551616::numeric"} {
		if !strings.Contains(databaseInstallerIdentitySQL, field) {
			t.Fatal("native/SQL comparison omitted", field)
		}
	}
}
