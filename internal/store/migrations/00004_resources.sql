-- F02 资源目录（设计 §5/§6/§7.1）
-- +goose Up
CREATE TABLE image_sources (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name text NOT NULL,
    remote_url text NOT NULL,
    protocol text NOT NULL DEFAULT 'simplestreams'
        CHECK (protocol IN ('simplestreams', 'incus')),
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_image_sources_name UNIQUE (name)
);

-- 默认受信任镜像来源（设计 §7.1：Incus images: 镜像源）。
INSERT INTO image_sources (name, remote_url, protocol)
VALUES ('images:', 'https://images.linuxcontainers.org', 'simplestreams');

CREATE TABLE storage_pools (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    name text NOT NULL,
    driver text NOT NULL,
    total_bytes bigint CHECK (total_bytes >= 0),
    used_bytes bigint CHECK (used_bytes >= 0),
    available_bytes bigint CHECK (available_bytes >= 0),
    is_default_root boolean NOT NULL DEFAULT false,
    observed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_storage_pools_node_name UNIQUE (node_id, name)
);

-- 每节点至多一个默认根盘池（设计 §6.1）。
CREATE UNIQUE INDEX uq_storage_pools_default_root ON storage_pools (node_id)
    WHERE is_default_root;

CREATE TABLE projects (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    user_id uuid NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    incus_name text NOT NULL,
    instance_limit integer CHECK (instance_limit > 0),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_projects_node_user UNIQUE (node_id, user_id),
    CONSTRAINT uq_projects_node_incus_name UNIQUE (node_id, incus_name)
);

CREATE TABLE instances (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    name text NOT NULL,
    desired_config jsonb NOT NULL,
    observed_state jsonb,
    observed_at timestamptz,
    config_version bigint NOT NULL DEFAULT 1 CHECK (config_version > 0),
    lifecycle_state text NOT NULL DEFAULT 'pending'
        CHECK (lifecycle_state IN ('pending', 'creating', 'running', 'stopped',
                                   'rebuilding', 'deleting', 'deleted', 'failed')),
    created_job_id uuid REFERENCES jobs (id) ON DELETE SET NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_instances_project_name UNIQUE (project_id, name)
);

CREATE INDEX idx_instances_project ON instances (project_id);
CREATE INDEX idx_instances_node_state ON instances (node_id, lifecycle_state);
CREATE INDEX idx_instances_created_job ON instances (created_job_id);

CREATE TABLE volumes (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id uuid NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    pool_id uuid NOT NULL REFERENCES storage_pools (id) ON DELETE RESTRICT,
    name text NOT NULL,
    size_bytes bigint NOT NULL CHECK (size_bytes > 0),
    state text NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending', 'creating', 'available', 'attaching', 'attached',
                         'detaching', 'resizing', 'deleting', 'deleted', 'failed')),
    attached_instance_id uuid REFERENCES instances (id) ON DELETE SET NULL,
    linux_account text,
    linux_uid integer CHECK (linux_uid >= 0),
    linux_gid integer CHECK (linux_gid >= 0),
    config_version bigint NOT NULL DEFAULT 1 CHECK (config_version > 0),
    observed_state jsonb,
    observed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_volumes_project_name UNIQUE (project_id, name)
);

-- 一块卷同时至多关联一个实例（单列即保证）；一个实例同时至多挂载一块独立卷（§6.3 /home）。
CREATE UNIQUE INDEX uq_volumes_attached_instance ON volumes (attached_instance_id)
    WHERE attached_instance_id IS NOT NULL;
CREATE INDEX idx_volumes_node_state ON volumes (node_id, state);
CREATE INDEX idx_volumes_pool ON volumes (pool_id);

CREATE TABLE gpus (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    node_id uuid NOT NULL REFERENCES nodes (id) ON DELETE CASCADE,
    device_id text NOT NULL,
    pci_address text,
    exclusive boolean NOT NULL DEFAULT false,
    observed_state jsonb,
    observed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT uq_gpus_node_device UNIQUE (node_id, device_id)
);

CREATE TABLE gpu_assignments (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    gpu_id uuid NOT NULL REFERENCES gpus (id) ON DELETE CASCADE,
    instance_id uuid NOT NULL REFERENCES instances (id) ON DELETE CASCADE,
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'released')),
    assigned_at timestamptz NOT NULL DEFAULT now(),
    released_at timestamptz
);

-- 同一 (GPU, 实例) 至多一条有效分配；独占 GPU 的"至多一个实例"由事务校验落实
-- （internal/store/gpu.go：锁定 gpus 行后计数有效分配），部分唯一索引无法引用 gpus.exclusive。
CREATE UNIQUE INDEX uq_gpu_assignments_active ON gpu_assignments (gpu_id, instance_id)
    WHERE state = 'active';
CREATE INDEX idx_gpu_assignments_instance ON gpu_assignments (instance_id);
CREATE INDEX idx_gpu_assignments_gpu ON gpu_assignments (gpu_id);

-- +goose Down
DROP TABLE gpu_assignments;
DROP TABLE gpus;
DROP TABLE volumes;
DROP TABLE instances;
DROP TABLE projects;
DROP TABLE storage_pools;
DROP TABLE image_sources;
