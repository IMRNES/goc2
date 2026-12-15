// Package store is the PostgreSQL persistence layer for goc2-server.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

// Store wraps the database handle.
type Store struct {
	DB *sql.DB
}

// Open connects to PostgreSQL and applies the schema.
func Open(ctx context.Context, dsn string) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(time.Hour)
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}
	s := &Store{DB: db}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func (s *Store) migrate(ctx context.Context) error {
	const schema = `
CREATE TABLE IF NOT EXISTS listeners (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	protocol TEXT NOT NULL DEFAULT 'http',
	host TEXT NOT NULL DEFAULT '0.0.0.0',
	port INTEGER NOT NULL,
	mode TEXT NOT NULL DEFAULT 'reverse',
	encoder TEXT NOT NULL DEFAULT 'aes',
	password TEXT NOT NULL DEFAULT '',
	domain TEXT NOT NULL DEFAULT '',
	front_host TEXT NOT NULL DEFAULT '',
	enabled BOOLEAN NOT NULL DEFAULT TRUE,
	status TEXT NOT NULL DEFAULT 'stopped',
	started_at TIMESTAMPTZ,
	last_error TEXT NOT NULL DEFAULT '',
	config JSONB NOT NULL DEFAULT '{}'::jsonb,
	notes TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	profile_id TEXT NOT NULL DEFAULT '',
	disguise_type TEXT NOT NULL DEFAULT 'none',
	beacon_protocol_version INTEGER NOT NULL DEFAULT 1,
	project_id TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE IF NOT EXISTS clients (
	id TEXT PRIMARY KEY,
	listener_id TEXT NOT NULL,
	hostname TEXT NOT NULL DEFAULT '',
	username TEXT NOT NULL DEFAULT '',
	os_type TEXT NOT NULL DEFAULT '',
	os_version TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT '',
	internal_ip TEXT NOT NULL DEFAULT '',
	external_ip TEXT NOT NULL DEFAULT '',
	process_name TEXT NOT NULL DEFAULT '',
	process_id INTEGER NOT NULL DEFAULT 0,
	privilege TEXT NOT NULL DEFAULT 'user',
	interval INTEGER NOT NULL DEFAULT 5,
	jitter DOUBLE PRECISION NOT NULL DEFAULT 0.2,
	last_beacon TIMESTAMPTZ NOT NULL DEFAULT now(),
	status TEXT NOT NULL DEFAULT 'active',
	tags JSONB NOT NULL DEFAULT '[]'::jsonb,
	notes TEXT NOT NULL DEFAULT '',
	chain_parent_id TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	integrity_level TEXT NOT NULL DEFAULT '',
	session_key TEXT NOT NULL DEFAULT '',
	beacon_protocol_version INTEGER NOT NULL DEFAULT 2
);
CREATE INDEX IF NOT EXISTS idx_clients_listener ON clients(listener_id);
CREATE TABLE IF NOT EXISTS tasks (
	id TEXT PRIMARY KEY,
	client_id TEXT NOT NULL,
	type TEXT NOT NULL,
	args JSONB NOT NULL DEFAULT '{}'::jsonb,
	status TEXT NOT NULL DEFAULT 'queued',
	output TEXT NOT NULL DEFAULT '',
	error TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	sent_at TIMESTAMPTZ,
	completed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_tasks_client ON tasks(client_id, created_at DESC);
CREATE TABLE IF NOT EXISTS credentials (
	id TEXT PRIMARY KEY,
	type TEXT NOT NULL DEFAULT 'password',
	username TEXT NOT NULL DEFAULT '',
	domain TEXT NOT NULL DEFAULT '',
	realm TEXT NOT NULL DEFAULT '',
	secret TEXT NOT NULL DEFAULT '',
	host TEXT NOT NULL DEFAULT '',
	source TEXT NOT NULL DEFAULT 'manual',
	notes TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS forwarders (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	vps_host TEXT NOT NULL,
	vps_port INTEGER NOT NULL,
	password TEXT NOT NULL DEFAULT '',
	notes TEXT NOT NULL DEFAULT '',
	created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS pty_sessions (
	id TEXT PRIMARY KEY,
	client_id TEXT NOT NULL,
	cols INTEGER NOT NULL DEFAULT 120,
	rows INTEGER NOT NULL DEFAULT 30,
	alive BOOLEAN NOT NULL DEFAULT TRUE,
	output BYTEA NOT NULL DEFAULT ''::bytea,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
`
	_, err := s.DB.ExecContext(ctx, schema)
	return err
}

// Listener is a callback endpoint definition.
type Listener struct {
	ID                    string         `json:"id"`
	Name                  string         `json:"name"`
	Protocol              string         `json:"protocol"`
	Host                  string         `json:"host"`
	Port                  int            `json:"port"`
	Mode                  string         `json:"mode"`
	Encoder               string         `json:"encoder"`
	Password              string         `json:"password"`
	Domain                string         `json:"domain"`
	FrontHost             string         `json:"frontHost"`
	Enabled               bool           `json:"enabled"`
	Status                string         `json:"status"`
	StartedAt             string         `json:"startedAt"`
	ClientCount           int            `json:"clientCount"`
	LastError             string         `json:"lastError"`
	Config                map[string]any `json:"config"`
	Notes                 string         `json:"notes"`
	CreatedAt             string         `json:"createdAt"`
	ProfileID             string         `json:"profileId"`
	DisguiseType          string         `json:"disguiseType"`
	BeaconProtocolVersion int            `json:"beaconProtocolVersion"`
	ProjectID             string         `json:"projectId"`
}

// Client is a registered beacon.
type Client struct {
	ID                    string   `json:"id"`
	ListenerID            string   `json:"listenerId"`
	Hostname              string   `json:"hostname"`
	Username              string   `json:"username"`
	OSType                string   `json:"osType"`
	OSVersion             string   `json:"osVersion"`
	Arch                  string   `json:"arch"`
	InternalIP            string   `json:"internalIp"`
	ExternalIP            string   `json:"externalIp"`
	ProcessName           string   `json:"processName"`
	ProcessID             int      `json:"processId"`
	Privilege             string   `json:"privilege"`
	Interval              int      `json:"interval"`
	Jitter                float64  `json:"jitter"`
	LastBeacon            string   `json:"lastBeacon"`
	Status                string   `json:"status"`
	Tags                  []string `json:"tags"`
	Notes                 string   `json:"notes"`
	ChainParentID         string   `json:"chainParentId"`
	CreatedAt             string   `json:"createdAt"`
	IntegrityLevel        string   `json:"integrityLevel"`
	SessionKey            string   `json:"sessionKey"`
	BeaconProtocolVersion int      `json:"beaconProtocolVersion"`
}

// Task is one queued command for a client.
type Task struct {
	ID          string         `json:"id"`
	ClientID    string         `json:"clientId"`
	Type        string         `json:"type"`
	Args        map[string]any `json:"args"`
	Status      string         `json:"status"`
	Output      string         `json:"output"`
	OutputBlob  string         `json:"outputBlobPath"`
	Error       string         `json:"error"`
	CreatedAt   string         `json:"createdAt"`
	SentAt      string         `json:"sentAt"`
	CompletedAt string         `json:"completedAt"`
}

func ts(t sql.NullTime) string {
	if !t.Valid {
		return ""
	}
	return t.Time.UTC().Format(time.RFC3339Nano)
}

func tsP(p time.Time) string { return p.UTC().Format(time.RFC3339Nano) }

// ---- listeners ----

// CreateListener inserts a listener.
func (s *Store) CreateListener(ctx context.Context, l *Listener) error {
	cfg, _ := json.Marshal(l.Config)
	if len(cfg) == 0 || string(cfg) == "null" {
		cfg = []byte("{}")
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO listeners
		(id,name,protocol,host,port,mode,encoder,password,domain,front_host,enabled,status,config,notes,profile_id,disguise_type,beacon_protocol_version,project_id)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		l.ID, l.Name, l.Protocol, l.Host, l.Port, l.Mode, l.Encoder, l.Password, l.Domain, l.FrontHost,
		l.Enabled, l.Status, cfg, l.Notes, l.ProfileID, l.DisguiseType, l.BeaconProtocolVersion, l.ProjectID)
	return err
}

// UpdateListener saves mutable fields.
func (s *Store) UpdateListener(ctx context.Context, l *Listener) error {
	cfg, _ := json.Marshal(l.Config)
	if len(cfg) == 0 || string(cfg) == "null" {
		cfg = []byte("{}")
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE listeners SET name=$2,protocol=$3,host=$4,port=$5,mode=$6,encoder=$7,password=$8,
		domain=$9,front_host=$10,enabled=$11,status=$12,config=$13,notes=$14 WHERE id=$1`,
		l.ID, l.Name, l.Protocol, l.Host, l.Port, l.Mode, l.Encoder, l.Password,
		l.Domain, l.FrontHost, l.Enabled, l.Status, cfg, l.Notes)
	return err
}

// SetListenerStatus updates runtime status fields.
func (s *Store) SetListenerStatus(ctx context.Context, id, status, lastErr string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE listeners SET status=$2, last_error=$3,
		started_at=CASE WHEN $2='running' AND started_at IS NULL THEN now() ELSE started_at END WHERE id=$1`,
		id, status, lastErr)
	return err
}

const listenerCols = `id,name,protocol,host,port,mode,encoder,password,domain,front_host,enabled,status,started_at,last_error,config,notes,created_at,profile_id,disguise_type,beacon_protocol_version,project_id,
	(SELECT count(*) FROM clients c WHERE c.listener_id=listeners.id)`

func scanListener(sc interface{ Scan(...any) error }) (*Listener, error) {
	var l Listener
	var started sql.NullTime
	var created time.Time
	var cfg []byte
	err := sc.Scan(&l.ID, &l.Name, &l.Protocol, &l.Host, &l.Port, &l.Mode, &l.Encoder, &l.Password,
		&l.Domain, &l.FrontHost, &l.Enabled, &l.Status, &started, &l.LastError, &cfg, &l.Notes,
		&created, &l.ProfileID, &l.DisguiseType, &l.BeaconProtocolVersion, &l.ProjectID, &l.ClientCount)
	if err != nil {
		return nil, err
	}
	l.StartedAt = ts(started)
	l.CreatedAt = tsP(created)
	_ = json.Unmarshal(cfg, &l.Config)
	if l.Config == nil {
		l.Config = map[string]any{}
	}
	return &l, nil
}

// ListListeners returns all listeners.
func (s *Store) ListListeners(ctx context.Context) ([]*Listener, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT `+listenerCols+` FROM listeners ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Listener{}
	for rows.Next() {
		l, err := scanListener(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// GetListener returns one listener by id.
func (s *Store) GetListener(ctx context.Context, id string) (*Listener, error) {
	row := s.DB.QueryRowContext(ctx, `SELECT `+listenerCols+` FROM listeners WHERE id=$1`, id)
	l, err := scanListener(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return l, err
}

// DeleteListener removes a listener.
func (s *Store) DeleteListener(ctx context.Context, id string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM listeners WHERE id=$1`, id)
	return err
}

// ---- clients ----

const clientCols = `id,listener_id,hostname,username,os_type,os_version,arch,internal_ip,external_ip,process_name,process_id,
	privilege,interval,jitter,last_beacon,status,tags,notes,chain_parent_id,created_at,integrity_level,session_key,beacon_protocol_version`

func scanClient(sc interface{ Scan(...any) error }) (*Client, error) {
	var c Client
	var last time.Time
	var created time.Time
	var tags []byte
	if err := sc.Scan(&c.ID, &c.ListenerID, &c.Hostname, &c.Username, &c.OSType, &c.OSVersion, &c.Arch,
		&c.InternalIP, &c.ExternalIP, &c.ProcessName, &c.ProcessID, &c.Privilege, &c.Interval, &c.Jitter,
		&last, &c.Status, &tags, &c.Notes, &c.ChainParentID, &created, &c.IntegrityLevel, &c.SessionKey,
		&c.BeaconProtocolVersion); err != nil {
		return nil, err
	}
	c.LastBeacon = tsP(last)
	c.CreatedAt = tsP(created)
	_ = json.Unmarshal(tags, &c.Tags)
	if c.Tags == nil {
		c.Tags = []string{}
	}
	return &c, nil
}

// ListClients returns all clients, optionally filtered by listener.
func (s *Store) ListClients(ctx context.Context, listenerID string) ([]*Client, error) {
	q := `SELECT ` + clientCols + ` FROM clients`
	args := []any{}
	if listenerID != "" {
		q += ` WHERE listener_id=$1`
		args = append(args, listenerID)
	}
	q += ` ORDER BY last_beacon DESC`
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Client{}
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetClient returns one client by id.
func (s *Store) GetClient(ctx context.Context, id string) (*Client, error) {
	row := s.DB.QueryRowContext(ctx, `SELECT `+clientCols+` FROM clients WHERE id=$1`, id)
	c, err := scanClient(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return c, err
}

// UpsertClient registers or refreshes a client heartbeat profile.
func (s *Store) UpsertClient(ctx context.Context, c *Client) error {
	tags, _ := json.Marshal(c.Tags)
	if len(tags) == 0 || string(tags) == "null" {
		tags = []byte("[]")
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO clients
		(id,listener_id,hostname,username,os_type,os_version,arch,internal_ip,external_ip,process_name,process_id,
		 privilege,interval,jitter,last_beacon,status,tags,notes,chain_parent_id,created_at,integrity_level,session_key,beacon_protocol_version)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,now(),'active',$15,$16,$17,now(),$18,$19,$20)
		ON CONFLICT (id) DO UPDATE SET
		 hostname=EXCLUDED.hostname, username=EXCLUDED.username, os_type=EXCLUDED.os_type,
		 os_version=EXCLUDED.os_version, arch=EXCLUDED.arch, internal_ip=EXCLUDED.internal_ip,
		 external_ip=EXCLUDED.external_ip, process_name=EXCLUDED.process_name, process_id=EXCLUDED.process_id,
		 privilege=EXCLUDED.privilege, interval=EXCLUDED.interval, jitter=EXCLUDED.jitter,
		 last_beacon=now(), status='active', integrity_level=EXCLUDED.integrity_level`,
		c.ID, c.ListenerID, c.Hostname, c.Username, c.OSType, c.OSVersion, c.Arch, c.InternalIP, c.ExternalIP,
		c.ProcessName, c.ProcessID, c.Privilege, c.Interval, c.Jitter, tags, c.Notes, c.ChainParentID,
		c.IntegrityLevel, c.SessionKey, c.BeaconProtocolVersion)
	return err
}

// TouchClient updates the heartbeat timestamp and requested sleep settings.
func (s *Store) TouchClient(ctx context.Context, id string, interval int, jitter *float64) error {
	if interval > 0 && jitter != nil {
		_, err := s.DB.ExecContext(ctx, `UPDATE clients SET last_beacon=now(), status='active', interval=$2, jitter=$3 WHERE id=$1`, id, interval, *jitter)
		return err
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE clients SET last_beacon=now(), status='active' WHERE id=$1`, id)
	return err
}

// SetClientNotes updates the operator note.
func (s *Store) SetClientNotes(ctx context.Context, id, notes string) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE clients SET notes=$2 WHERE id=$1`, id, notes)
	return err
}

// DeleteClient removes a client and its tasks.
func (s *Store) DeleteClient(ctx context.Context, id string) error {
	_, _ = s.DB.ExecContext(ctx, `DELETE FROM tasks WHERE client_id=$1`, id)
	_, err := s.DB.ExecContext(ctx, `DELETE FROM clients WHERE id=$1`, id)
	return err
}

// MarkStaleClients flips statuses of clients that stopped checking in.
func (s *Store) MarkStaleClients(ctx context.Context) {
	_, _ = s.DB.ExecContext(ctx, `UPDATE clients SET status='offline'
		WHERE status IN ('active','idle') AND last_beacon < now() - interval '5 minutes'`)
}

// ---- tasks ----

// EnqueueTask inserts a queued task and returns it.
func (s *Store) EnqueueTask(ctx context.Context, clientID, typ string, args map[string]any) (*Task, error) {
	if args == nil {
		args = map[string]any{}
	}
	raw, _ := json.Marshal(args)
	t := &Task{ID: "t_" + randHex(), ClientID: clientID, Type: typ, Args: args, Status: "queued"}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO tasks (id,client_id,type,args,status) VALUES ($1,$2,$3,$4,'queued')`,
		t.ID, clientID, typ, raw)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// PopTasks returns up to n queued tasks for a client and marks them sent.
func (s *Store) PopTasks(ctx context.Context, clientID string, n int) ([]map[string]any, error) {
	rows, err := s.DB.QueryContext(ctx, `UPDATE tasks SET status='sent', sent_at=now()
		WHERE id IN (SELECT id FROM tasks WHERE client_id=$1 AND status='queued' ORDER BY created_at ASC LIMIT $2 FOR UPDATE SKIP LOCKED)
		RETURNING id,type,args`, clientID, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, typ string
		var raw []byte
		if err := rows.Scan(&id, &typ, &raw); err != nil {
			return nil, err
		}
		var args map[string]any
		_ = json.Unmarshal(raw, &args)
		if args == nil {
			args = map[string]any{}
		}
		out = append(out, map[string]any{"id": id, "type": typ, "args": args})
	}
	return out, rows.Err()
}

// CompleteTask stores a task result.
func (s *Store) CompleteTask(ctx context.Context, taskID, output, errMsg string) error {
	status := "done"
	if errMsg != "" {
		status = "failed"
	}
	_, err := s.DB.ExecContext(ctx, `UPDATE tasks SET status=$2, output=$3, error=$4, completed_at=now() WHERE id=$1`,
		taskID, status, output, errMsg)
	return err
}

// ListTasks returns a client's tasks, newest first, optionally filtered by task id.
func (s *Store) ListTasks(ctx context.Context, clientID, taskID string, limit int) ([]*Task, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	q := `SELECT id,client_id,type,args,status,output,error,created_at,sent_at,completed_at FROM tasks WHERE client_id=$1`
	args := []any{clientID}
	if taskID != "" {
		q += ` AND id=$2`
		args = append(args, taskID)
	}
	q += fmt.Sprintf(` ORDER BY created_at DESC LIMIT %d`, limit)
	rows, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Task{}
	for rows.Next() {
		var t Task
		var raw []byte
		var created time.Time
		var sent, done sql.NullTime
		if err := rows.Scan(&t.ID, &t.ClientID, &t.Type, &raw, &t.Status, &t.Output, &t.Error, &created, &sent, &done); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &t.Args)
		if t.Args == nil {
			t.Args = map[string]any{}
		}
		t.CreatedAt = tsP(created)
		t.SentAt = ts(sent)
		t.CompletedAt = ts(done)
		out = append(out, &t)
	}
	return out, rows.Err()
}

// ---- credentials / forwarders ----

// ListCredentials returns stored credentials.
func (s *Store) ListCredentials(ctx context.Context) ([]map[string]any, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,type,username,domain,realm,secret,host,source,notes,created_at FROM credentials ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, typ, user, domain, realm, secret, host, source, notes string
		var created time.Time
		if err := rows.Scan(&id, &typ, &user, &domain, &realm, &secret, &host, &source, &notes, &created); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": id, "type": typ, "username": user, "domain": domain,
			"realm": realm, "secret": secret, "host": host, "source": source, "notes": notes, "createdAt": tsP(created)})
	}
	return out, rows.Err()
}

// AddCredential stores a credential record.
func (s *Store) AddCredential(ctx context.Context, typ, user, domain, realm, secret, host, source, notes string) (string, error) {
	id := "cr_" + randHex()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO credentials (id,type,username,domain,realm,secret,host,source,notes) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		id, typ, user, domain, realm, secret, host, source, notes)
	return id, err
}

// ListForwarders returns configured forwarders.
func (s *Store) ListForwarders(ctx context.Context) ([]map[string]any, error) {
	rows, err := s.DB.QueryContext(ctx, `SELECT id,name,vps_host,vps_port,password,notes,created_at FROM forwarders ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, host, pass, notes string
		var port int
		var created time.Time
		if err := rows.Scan(&id, &name, &host, &port, &pass, &notes, &created); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"id": id, "name": name, "vps_host": host, "vps_port": port,
			"password": pass, "notes": notes, "createdAt": tsP(created)})
	}
	return out, rows.Err()
}

// AddForwarder inserts a forwarder.
func (s *Store) AddForwarder(ctx context.Context, name, host string, port int, pass, notes string) (string, error) {
	id := "fw_" + randHex()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO forwarders (id,name,vps_host,vps_port,password,notes) VALUES ($1,$2,$3,$4,$5,$6)`,
		id, name, host, port, pass, notes)
	return id, err
}

// DeleteForwarder removes a forwarder.
func (s *Store) DeleteForwarder(ctx context.Context, id string) error {
	_, err := s.DB.ExecContext(ctx, `DELETE FROM forwarders WHERE id=$1`, id)
	return err
}

// ---- pty ----

// CreatePTY stores a new pty session.
func (s *Store) CreatePTY(ctx context.Context, clientID string, cols, rows int) (string, error) {
	id := "pty_" + randHex()
	_, err := s.DB.ExecContext(ctx, `INSERT INTO pty_sessions (id,client_id,cols,rows,alive) VALUES ($1,$2,$3,$4,TRUE)`, id, clientID, cols, rows)
	return id, err
}

// AppendPTY appends output bytes to a pty session.
func (s *Store) AppendPTY(ctx context.Context, clientID, sid string, data []byte) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE pty_sessions SET output = output || $3, updated_at=now()
		WHERE id=$2 AND client_id=$1`, clientID, sid, data)
	return err
}

// SetPTYAlive marks a pty session alive/dead.
func (s *Store) SetPTYAlive(ctx context.Context, clientID, sid string, alive bool) error {
	_, err := s.DB.ExecContext(ctx, `UPDATE pty_sessions SET alive=$3, updated_at=now() WHERE id=$2 AND client_id=$1`, clientID, sid, alive)
	return err
}

// PTYStream returns output bytes from offset cursor, the new cursor, and liveness.
func (s *Store) PTYStream(ctx context.Context, clientID, sid string, cursor int) ([]byte, int, bool, error) {
	var out []byte
	var alive bool
	err := s.DB.QueryRowContext(ctx, `SELECT output, alive FROM pty_sessions WHERE id=$2 AND client_id=$1`, clientID, sid).Scan(&out, &alive)
	if err == sql.ErrNoRows {
		return nil, cursor, false, nil
	}
	if err != nil {
		return nil, cursor, false, err
	}
	if cursor < 0 {
		cursor = 0
	}
	if cursor > len(out) {
		cursor = len(out)
	}
	return out[cursor:], len(out), alive, nil
}

func randHex() string {
	const hexdigits = "0123456789abcdef"
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] = hexdigits[int(b[i])%16]
	}
	return string(b)
}
