package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func pgConstraintName(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.ConstraintName
	}
	return ""
}

// TestForeignKeyLeadingIndexes 规格 §2“外键均建索引”：外键列须有以该列为
// 前导列的可用索引（RI 级联/SET NULL 反查路径）。复查应修项 2 回归。
func TestForeignKeyLeadingIndexes(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	for _, fk := range []struct{ table, column string }{
		{"projects", "user_id"},
		{"grants", "granted_by"},
		{"audit_events", "job_id"},
		{"drift_records", "resolved_by"},
	} {
		var n int
		err := s.Pool().QueryRow(ctx, `
			SELECT count(*) FROM pg_index i
			JOIN pg_class c ON c.oid = i.indrelid
			JOIN pg_namespace ns ON ns.oid = c.relnamespace
			JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = i.indkey[0]
			WHERE ns.nspname = 'public' AND c.relname = $1 AND a.attname = $2
				AND i.indisvalid`, fk.table, fk.column).Scan(&n)
		if err != nil {
			t.Fatalf("查询 %s.%s 前导索引: %v", fk.table, fk.column, err)
		}
		if n == 0 {
			t.Errorf("%s.%s 缺前导列索引（规格 §2 外键均建索引）", fk.table, fk.column)
		}
	}
}

func TestUniqueConstraints(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID := mustUser(t, s)
	nodeID := mustNode(t, s)

	t.Run("users_identity", func(t *testing.T) {
		issuer, subject := "https://id.example.test", uuid.NewString()
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO users (zitadel_issuer, zitadel_subject, username) VALUES ($1, $2, 'a')`, issuer, subject)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Pool().Exec(ctx, `
			INSERT INTO users (zitadel_issuer, zitadel_subject, username) VALUES ($1, $2, 'b')`, issuer, subject)
		if pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
	})

	t.Run("nodes_name", func(t *testing.T) {
		name := "dup-" + uuid.NewString()[:8]
		if _, err := s.Pool().Exec(ctx, `INSERT INTO nodes (name) VALUES ($1)`, name); err != nil {
			t.Fatal(err)
		}
		_, err := s.Pool().Exec(ctx, `INSERT INTO nodes (name) VALUES ($1)`, name)
		if pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
	})

	t.Run("projects_node_user", func(t *testing.T) {
		mustProject(t, s, nodeID, userID)
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO projects (node_id, user_id, incus_name) VALUES ($1, $2, $3)`,
			nodeID, userID, "another-"+uuid.NewString()[:8])
		if pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
	})

	t.Run("jwt_consumptions_jti", func(t *testing.T) {
		jti := uuid.NewString()
		exp := time.Now().Add(2 * time.Minute)
		if _, err := s.Pool().Exec(ctx, `
			INSERT INTO jwt_consumptions (jti, node_id, purpose, expires_at) VALUES ($1, $2, 'register', $3)`,
			jti, nodeID, exp); err != nil {
			t.Fatal(err)
		}
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO jwt_consumptions (jti, node_id, purpose, expires_at) VALUES ($1, $2, 'recover', $3)`,
			jti, nodeID, exp)
		if pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
	})

	t.Run("certificates_serial", func(t *testing.T) {
		serial := uuid.NewString()
		nb, na := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		insert := func(fp string) error {
			_, err := s.Pool().Exec(ctx, `
				INSERT INTO certificates (kind, serial_number, fingerprint_sha256, not_before, not_after, pem)
				VALUES ('controller_server', $1, $2, $3, $4, 'pem')`, serial, fp, nb, na)
			return err
		}
		if err := insert(uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		if err := insert(uuid.NewString()); pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
	})

	t.Run("grants_platform_null_target", func(t *testing.T) {
		// 平台作用域 target_id 为 NULL，NULLS NOT DISTINCT 保证重复授权被拒绝。
		if _, err := s.Pool().Exec(ctx, `
			INSERT INTO grants (user_id, scope, permission) VALUES ($1, 'platform', 'platform_admin')`, userID); err != nil {
			t.Fatal(err)
		}
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO grants (user_id, scope, permission) VALUES ($1, 'platform', 'platform_admin')`, userID)
		if pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
	})
}

func TestCheckConstraints(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID := mustUser(t, s)
	nodeID := mustNode(t, s)

	t.Run("grants_scope_permission", func(t *testing.T) {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO grants (user_id, scope, target_id, permission)
			VALUES ($1, 'instance', $2, 'platform_admin')`, userID, uuid.New())
		if pgCode(err) != "23514" {
			t.Fatalf("期望检查约束 23514，得到 %v", err)
		}
	})

	t.Run("grants_project_instance_delete_rejected", func(t *testing.T) {
		// 迁移 00008：instance_delete 仅允许实例作用域，Project 级被 CHECK 拒绝。
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO grants (user_id, scope, target_id, permission)
			VALUES ($1, 'project', $2, 'instance_delete')`, userID, uuid.New())
		if pgCode(err) != "23514" {
			t.Fatalf("期望检查约束 23514，得到 %v", err)
		}
	})

	t.Run("grants_instance_delete_allowed", func(t *testing.T) {
		// 实例作用域 instance_delete 落库成功（设计 §2.2 删除列在实例行）。
		if _, err := s.Pool().Exec(ctx, `
			INSERT INTO grants (user_id, scope, target_id, permission)
			VALUES ($1, 'instance', $2, 'instance_delete')`, userID, uuid.New()); err != nil {
			t.Fatalf("实例级删除授权应落库成功: %v", err)
		}
	})

	t.Run("grants_platform_requires_null_target", func(t *testing.T) {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO grants (user_id, scope, target_id, permission)
			VALUES ($1, 'platform', $2, 'platform_admin')`, userID, uuid.New())
		if pgCode(err) != "23514" {
			t.Fatalf("期望检查约束 23514，得到 %v", err)
		}
	})

	t.Run("certificates_gateway_requires_node", func(t *testing.T) {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO certificates (kind, serial_number, fingerprint_sha256, not_before, not_after, pem)
			VALUES ('gateway_client', $1, $2, now(), now() + interval '1 hour', 'pem')`,
			uuid.NewString(), uuid.NewString())
		if pgCode(err) != "23514" {
			t.Fatalf("期望检查约束 23514，得到 %v", err)
		}
	})

	t.Run("jobs_status_enum", func(t *testing.T) {
		_, err := s.Pool().Exec(ctx, `INSERT INTO jobs (kind, status) VALUES ('x', 'bogus')`)
		if pgCode(err) != "23514" {
			t.Fatalf("期望检查约束 23514，得到 %v", err)
		}
	})

	t.Run("drift_resolution", func(t *testing.T) {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO drift_records (node_id, resource_kind, resource_id, status)
			VALUES ($1, 'instance', $2, 'resolved')`, nodeID, uuid.New())
		if pgCode(err) != "23514" {
			t.Fatalf("期望检查约束 23514，得到 %v", err)
		}
	})
}

func TestPartialUniqueIndexes(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	userID := mustUser(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	poolID := mustPool(t, s, nodeID)
	instA := mustInstance(t, s, projectID, nodeID)
	instB := mustInstance(t, s, projectID, nodeID)

	t.Run("node_jwt_keys_one_active", func(t *testing.T) {
		// 测试用随机值，不含真实密钥。
		key := make([]byte, 32)
		if _, err := s.Pool().Exec(ctx, `
			INSERT INTO node_jwt_keys (node_id, key_version, encrypted_key, encryption_key_version)
			VALUES ($1, 1, $2, 'mk-1')`, nodeID, key); err != nil {
			t.Fatal(err)
		}
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO node_jwt_keys (node_id, key_version, encrypted_key, encryption_key_version)
			VALUES ($1, 2, $2, 'mk-1')`, nodeID, key)
		if pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
		// 撤销旧密钥后可登记新密钥。
		if _, err := s.Pool().Exec(ctx, `
			UPDATE node_jwt_keys SET status = 'revoked', revoked_at = now() WHERE node_id = $1 AND key_version = 1`, nodeID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `
			INSERT INTO node_jwt_keys (node_id, key_version, encrypted_key, encryption_key_version)
			VALUES ($1, 2, $2, 'mk-1')`, nodeID, key); err != nil {
			t.Fatalf("撤销后应可登记新密钥: %v", err)
		}
	})

	t.Run("storage_pools_one_default_root", func(t *testing.T) {
		if _, err := s.Pool().Exec(ctx, `
			UPDATE storage_pools SET is_default_root = true WHERE id = $1`, poolID); err != nil {
			t.Fatal(err)
		}
		other := mustPool(t, s, nodeID)
		_, err := s.Pool().Exec(ctx, `UPDATE storage_pools SET is_default_root = true WHERE id = $1`, other)
		if pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
	})

	t.Run("volumes_one_per_instance", func(t *testing.T) {
		insertVol := func(name string, inst uuid.UUID) error {
			_, err := s.Pool().Exec(ctx, `
				INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, attached_instance_id)
				VALUES ($1, $2, $3, $4, 1073741824, $5)`, projectID, nodeID, poolID, name, inst)
			return err
		}
		if err := insertVol("v-"+uuid.NewString()[:8], instA); err != nil {
			t.Fatal(err)
		}
		if err := insertVol("v-"+uuid.NewString()[:8], instA); pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
		if err := insertVol("v-"+uuid.NewString()[:8], instB); err != nil {
			t.Fatalf("不同实例应可各挂一块卷: %v", err)
		}
	})

	t.Run("gpu_assignments_active_pair", func(t *testing.T) {
		gpuID := mustGPU(t, s, nodeID, false)
		if _, err := s.CreateGPUAssignment(ctx, gpuID, instA); err != nil {
			t.Fatal(err)
		}
		_, err := s.CreateGPUAssignment(ctx, gpuID, instA)
		if !errors.Is(err, ErrResourceConflict) {
			t.Fatalf("期望资源冲突，得到 %v", err)
		}
	})

	t.Run("instance_host_keys_active_algorithm", func(t *testing.T) {
		insertKey := func(algo, fp string) error {
			_, err := s.Pool().Exec(ctx, `
				INSERT INTO instance_host_keys (instance_id, algorithm, public_key, fingerprint_sha256)
				VALUES ($1, $2, 'pub', $3)`, instA, algo, fp)
			return err
		}
		if err := insertKey("ssh-ed25519", uuid.NewString()); err != nil {
			t.Fatal(err)
		}
		if err := insertKey("ssh-ed25519", uuid.NewString()); pgCode(err) != "23505" {
			t.Fatalf("期望唯一冲突 23505，得到 %v", err)
		}
		if err := insertKey("ssh-rsa", uuid.NewString()); err != nil {
			t.Fatalf("不同算法应可登记: %v", err)
		}
	})
}

// TestForeignKeyDeletePolicies 规格 §2 删除策略：归属关系 CASCADE、登记引用
// SET NULL、存储池被卷引用时 RESTRICT（复查应修项 5 约束类覆盖）。
func TestForeignKeyDeletePolicies(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()

	t.Run("volumes_pool_restrict", func(t *testing.T) {
		nodeID := mustNode(t, s)
		userID := mustUser(t, s)
		projectID := mustProject(t, s, nodeID, userID)
		poolID := mustPool(t, s, nodeID)
		if _, err := s.Pool().Exec(ctx, `
			INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
			VALUES ($1, $2, $3, $4, 1073741824)`,
			projectID, nodeID, poolID, "v-"+uuid.NewString()[:8]); err != nil {
			t.Fatal(err)
		}
		_, err := s.Pool().Exec(ctx, `DELETE FROM storage_pools WHERE id = $1`, poolID)
		if pgCode(err) != "23001" {
			t.Fatalf("被卷引用的池删除应 RESTRICT（23001），得到 %v", err)
		}
	})

	t.Run("projects_user_cascade", func(t *testing.T) {
		nodeID := mustNode(t, s)
		userID := mustUser(t, s)
		projectID := mustProject(t, s, nodeID, userID)
		poolID := mustPool(t, s, nodeID)
		instID := mustInstance(t, s, projectID, nodeID)
		if _, err := s.Pool().Exec(ctx, `
			INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
			VALUES ($1, $2, $3, $4, 1073741824)`,
			projectID, nodeID, poolID, "v-"+uuid.NewString()[:8]); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `DELETE FROM users WHERE id = $1`, userID); err != nil {
			t.Fatalf("删除用户应级联删除 Project: %v", err)
		}
		for _, tc := range []struct {
			table string
			id    uuid.UUID
		}{{"projects", projectID}, {"instances", instID}} {
			var n int
			if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM `+tc.table+` WHERE id = $1`, tc.id).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Fatalf("%s 应随用户级联删除", tc.table)
			}
		}
		var vols int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM volumes WHERE project_id = $1`, projectID).Scan(&vols); err != nil {
			t.Fatal(err)
		}
		if vols != 0 {
			t.Fatal("volumes 应随 Project 级联删除")
		}
	})

	t.Run("grants_granted_by_set_null", func(t *testing.T) {
		owner := mustUser(t, s)
		granter := mustUser(t, s)
		var grantID uuid.UUID
		if err := s.Pool().QueryRow(ctx, `
			INSERT INTO grants (user_id, scope, target_id, permission, granted_by)
			VALUES ($1, 'instance', $2, 'view', $3) RETURNING id`,
			owner, uuid.New(), granter).Scan(&grantID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `DELETE FROM users WHERE id = $1`, granter); err != nil {
			t.Fatal(err)
		}
		var grantedBy *uuid.UUID
		if err := s.Pool().QueryRow(ctx, `SELECT granted_by FROM grants WHERE id = $1`, grantID).Scan(&grantedBy); err != nil {
			t.Fatalf("授权应保留（granted_by SET NULL）: %v", err)
		}
		if grantedBy != nil {
			t.Fatalf("granted_by 应置 NULL，得到 %v", grantedBy)
		}
	})

	t.Run("audit_events_job_set_null", func(t *testing.T) {
		nodeID := mustNode(t, s)
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID))
		if err != nil {
			t.Fatal(err)
		}
		var eventID uuid.UUID
		if err := s.Pool().QueryRow(ctx, `
			INSERT INTO audit_events (action, job_id) VALUES ('job_result', $1) RETURNING id`, job.ID).Scan(&eventID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `DELETE FROM jobs WHERE id = $1`, job.ID); err != nil {
			t.Fatal(err)
		}
		var jobID *uuid.UUID
		if err := s.Pool().QueryRow(ctx, `SELECT job_id FROM audit_events WHERE id = $1`, eventID).Scan(&jobID); err != nil {
			t.Fatalf("审计事件应保留（job_id SET NULL）: %v", err)
		}
		if jobID != nil {
			t.Fatalf("job_id 应置 NULL，得到 %v", jobID)
		}
	})

	t.Run("instances_created_job_set_null", func(t *testing.T) {
		nodeID := mustNode(t, s)
		userID := mustUser(t, s)
		projectID := mustProject(t, s, nodeID, userID)
		instID := mustInstance(t, s, projectID, nodeID)
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_create", nodeID))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `UPDATE instances SET created_job_id = $1 WHERE id = $2`, job.ID, instID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `DELETE FROM jobs WHERE id = $1`, job.ID); err != nil {
			t.Fatal(err)
		}
		var createdJob *uuid.UUID
		if err := s.Pool().QueryRow(ctx, `SELECT created_job_id FROM instances WHERE id = $1`, instID).Scan(&createdJob); err != nil {
			t.Fatal(err)
		}
		if createdJob != nil {
			t.Fatalf("created_job_id 应置 NULL，得到 %v", createdJob)
		}
	})

	t.Run("volumes_attached_instance_set_null", func(t *testing.T) {
		nodeID := mustNode(t, s)
		userID := mustUser(t, s)
		projectID := mustProject(t, s, nodeID, userID)
		poolID := mustPool(t, s, nodeID)
		instID := mustInstance(t, s, projectID, nodeID)
		var volID uuid.UUID
		if err := s.Pool().QueryRow(ctx, `
			INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, attached_instance_id)
			VALUES ($1, $2, $3, $4, 1073741824, $5) RETURNING id`,
			projectID, nodeID, poolID, "v-"+uuid.NewString()[:8], instID).Scan(&volID); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `DELETE FROM instances WHERE id = $1`, instID); err != nil {
			t.Fatal(err)
		}
		var attached *uuid.UUID
		if err := s.Pool().QueryRow(ctx, `SELECT attached_instance_id FROM volumes WHERE id = $1`, volID).Scan(&attached); err != nil {
			t.Fatalf("卷应保留（attached_instance_id SET NULL）: %v", err)
		}
		if attached != nil {
			t.Fatalf("attached_instance_id 应置 NULL，得到 %v", attached)
		}
	})

	t.Run("job_locks_cascade", func(t *testing.T) {
		nodeID := mustNode(t, s)
		job, _, err := s.EnqueueJob(ctx, enqueueParams("instance_power", nodeID, "instance:fk-cascade"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `DELETE FROM jobs WHERE id = $1`, job.ID); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM job_resource_locks WHERE job_id = $1`, job.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatal("资源锁应随任务级联删除")
		}
	})

	t.Run("node_delete_cascade_order", func(t *testing.T) {
		// 节点+池+Project+卷齐备时删除节点应成功：projects 级联先删除卷，
		// 池级联引发的 RESTRICT 检查后执行时引用已消失（AFTER 事件按入队顺序）。
		nodeID := mustNode(t, s)
		userID := mustUser(t, s)
		projectID := mustProject(t, s, nodeID, userID)
		poolID := mustPool(t, s, nodeID)
		if _, err := s.Pool().Exec(ctx, `
			INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
			VALUES ($1, $2, $3, $4, 1073741824)`,
			projectID, nodeID, poolID, "v-"+uuid.NewString()[:8]); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Pool().Exec(ctx, `DELETE FROM nodes WHERE id = $1`, nodeID); err != nil {
			t.Fatalf("节点删除应级联成功: %v", err)
		}
		var n int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM storage_pools WHERE node_id = $1`, nodeID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Fatal("存储池应随节点级联删除")
		}
	})
}

// TestCaMaterialSingleRow ca_material 单行约束（id boolean PK DEFAULT true CHECK (id)）。
func TestCaMaterialSingleRow(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	key := []byte{9, 8, 7} // 测试用随机占位值，非真实密钥
	insert := func(id any) error {
		if id == nil {
			_, err := s.Pool().Exec(ctx, `
				INSERT INTO ca_material (certificate_pem, encrypted_private_key, encryption_key_version)
				VALUES ('pem', $1, 'mk-1')`, key)
			return err
		}
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO ca_material (id, certificate_pem, encrypted_private_key, encryption_key_version)
			VALUES ($1, 'pem', $2, 'mk-1')`, id, key)
		return err
	}
	if err := insert(nil); err != nil {
		t.Fatal(err)
	}
	if err := insert(nil); pgCode(err) != "23505" {
		t.Fatalf("第二行应主键冲突 23505，得到 %v", err)
	}
	if err := insert(false); pgCode(err) != "23514" {
		t.Fatalf("id=false 应 CHECK 拒绝 23514，得到 %v", err)
	}
}

// TestCertificatesFingerprintAndValidity 指纹唯一与有效期 CHECK（复查应修项 5）。
func TestCertificatesFingerprintAndValidity(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nb, na := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	insert := func(serial, fp string, notBefore, notAfter time.Time) error {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO certificates (kind, serial_number, fingerprint_sha256, not_before, not_after, pem)
			VALUES ('controller_server', $1, $2, $3, $4, 'pem')`, serial, fp, notBefore, notAfter)
		return err
	}
	fp := uuid.NewString()
	if err := insert(uuid.NewString(), fp, nb, na); err != nil {
		t.Fatal(err)
	}
	if err := insert(uuid.NewString(), fp, nb, na); pgCode(err) != "23505" {
		t.Fatalf("重复指纹应 23505，得到 %v", err)
	}
	if err := insert(uuid.NewString(), uuid.NewString(), na, na); pgCode(err) != "23514" {
		t.Fatalf("not_after=not_before 应 23514，得到 %v", err)
	}
	if err := insert(uuid.NewString(), uuid.NewString(), na, nb); pgCode(err) != "23514" {
		t.Fatalf("not_after<not_before 应 23514，得到 %v", err)
	}
}

// TestNodeJWTKeysVersionUnique UNIQUE(node_id, key_version) 含已撤销行；key_version>0。
func TestNodeJWTKeysVersionUnique(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	key := []byte{1, 2, 3} // 测试用随机占位值，非真实密钥
	insert := func(version int) error {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO node_jwt_keys (node_id, key_version, encrypted_key, encryption_key_version)
			VALUES ($1, $2, $3, 'mk-1')`, nodeID, version, key)
		return err
	}
	if err := insert(1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, `
		UPDATE node_jwt_keys SET status = 'revoked', revoked_at = now()
		WHERE node_id = $1 AND key_version = 1`, nodeID); err != nil {
		t.Fatal(err)
	}
	// 全量唯一约束不排除已撤销行：同版本号再登记被拒。
	if err := insert(1); pgCode(err) != "23505" {
		t.Fatalf("已撤销版本号再登记应 23505，得到 %v", err)
	}
	if err := insert(0); pgCode(err) != "23514" {
		t.Fatalf("key_version=0 应 23514，得到 %v", err)
	}
}

// TestUserSSHKeysFingerprintUnique 公钥指纹全局唯一。
func TestUserSSHKeysFingerprintUnique(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID := mustUser(t, s)
	fp := uuid.NewString()
	insert := func() error {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO user_ssh_keys (user_id, public_key, fingerprint_sha256)
			VALUES ($1, 'pub', $2)`, userID, fp)
		return err
	}
	if err := insert(); err != nil {
		t.Fatal(err)
	}
	if err := insert(); pgCode(err) != "23505" {
		t.Fatalf("重复指纹应 23505，得到 %v", err)
	}
}

// TestInstanceHostKeysFingerprintUnique UNIQUE(instance_id, fingerprint_sha256)
// 跨算法仍拒绝重复指纹（部分唯一索引仅约束 active 算法对）。
func TestInstanceHostKeysFingerprintUnique(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	userID := mustUser(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	instID := mustInstance(t, s, projectID, nodeID)
	fp := uuid.NewString()
	insert := func(algo string) error {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO instance_host_keys (instance_id, algorithm, public_key, fingerprint_sha256)
			VALUES ($1, $2, 'pub', $3)`, instID, algo, fp)
		return err
	}
	if err := insert("ssh-ed25519"); err != nil {
		t.Fatal(err)
	}
	if err := insert("ssh-rsa"); pgCode(err) != "23505" {
		t.Fatalf("同实例重复指纹（不同算法）应 23505，得到 %v", err)
	}
}

// TestGrantsScopedTargetRequired 非 platform 作用域 target_id 必填（CHECK）。
func TestGrantsScopedTargetRequired(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	userID := mustUser(t, s)
	for _, scope := range []string{"project", "instance"} {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO grants (user_id, scope, permission) VALUES ($1, $2, 'view')`, userID, scope)
		if pgCode(err) != "23514" {
			t.Fatalf("%s 作用域缺 target_id 应 23514，得到 %v", scope, err)
		}
	}
}

// TestNumericChecks 数值 CHECK：size_bytes/config_version/instance_limit/字节数/数字身份。
func TestNumericChecks(t *testing.T) {
	s := newTestStore(t)
	ctx := context.Background()
	nodeID := mustNode(t, s)
	userID := mustUser(t, s)
	projectID := mustProject(t, s, nodeID, userID)
	poolID := mustPool(t, s, nodeID)

	t.Run("volumes_size_bytes_positive", func(t *testing.T) {
		for _, size := range []int64{0, -1} {
			_, err := s.Pool().Exec(ctx, `
				INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes)
				VALUES ($1, $2, $3, $4, $5)`,
				projectID, nodeID, poolID, "v-"+uuid.NewString()[:8], size)
			if pgCode(err) != "23514" {
				t.Fatalf("size_bytes=%d 应 23514，得到 %v", size, err)
			}
		}
	})

	t.Run("config_version_positive", func(t *testing.T) {
		_, err := s.Pool().Exec(ctx, `
			INSERT INTO instances (project_id, node_id, name, desired_config, config_version)
			VALUES ($1, $2, $3, '{}'::jsonb, 0)`,
			projectID, nodeID, "i-"+uuid.NewString()[:8])
		if pgCode(err) != "23514" {
			t.Fatalf("instances.config_version=0 应 23514，得到 %v", err)
		}
		_, err = s.Pool().Exec(ctx, `
			INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, config_version)
			VALUES ($1, $2, $3, $4, 1073741824, 0)`,
			projectID, nodeID, poolID, "v-"+uuid.NewString()[:8])
		if pgCode(err) != "23514" {
			t.Fatalf("volumes.config_version=0 应 23514，得到 %v", err)
		}
	})

	t.Run("projects_instance_limit_positive", func(t *testing.T) {
		for _, limit := range []int{0, -1} {
			_, err := s.Pool().Exec(ctx, `
				INSERT INTO projects (node_id, user_id, incus_name, instance_limit)
				VALUES ($1, $2, $3, $4)`,
				nodeID, userID, "p-"+uuid.NewString()[:12], limit)
			if pgCode(err) != "23514" {
				t.Fatalf("instance_limit=%d 应 23514，得到 %v", limit, err)
			}
		}
	})

	t.Run("storage_pools_bytes_non_negative", func(t *testing.T) {
		for _, col := range []string{"total_bytes", "used_bytes", "available_bytes"} {
			_, err := s.Pool().Exec(ctx, `
				INSERT INTO storage_pools (node_id, name, driver, `+col+`)
				VALUES ($1, $2, 'zfs', -1)`,
				nodeID, "pool-"+uuid.NewString()[:8])
			if pgCode(err) != "23514" {
				t.Fatalf("%s=-1 应 23514，得到 %v", col, err)
			}
		}
	})

	t.Run("volumes_linux_ids_non_negative", func(t *testing.T) {
		for _, col := range []string{"linux_uid", "linux_gid"} {
			_, err := s.Pool().Exec(ctx, `
				INSERT INTO volumes (project_id, node_id, pool_id, name, size_bytes, `+col+`)
				VALUES ($1, $2, $3, $4, 1073741824, -1)`,
				projectID, nodeID, poolID, "v-"+uuid.NewString()[:8])
			if pgCode(err) != "23514" {
				t.Fatalf("%s=-1 应 23514，得到 %v", col, err)
			}
		}
	})
}

func TestDefaultImageSourceSeeded(t *testing.T) {
	s := newTestStore(t)
	var name string
	err := s.Pool().QueryRow(context.Background(), `
		SELECT name FROM image_sources WHERE enabled`).Scan(&name)
	if err != nil {
		t.Fatalf("查询默认镜像来源: %v", err)
	}
	if name != "images:" {
		t.Fatalf("默认镜像来源期望 images:，得到 %q", name)
	}
}
