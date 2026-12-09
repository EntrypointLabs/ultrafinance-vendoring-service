-- =============================================================================
-- Business check
-- What a business sends to be verified before it may go live: its legal name
-- and country, its owners and directors, and its documents. The files sit in
-- a private bucket; a document row only names one. organization.kyb_status
-- keeps the outcome every service reads; this table keeps the steps before it.
-- =============================================================================

create table business_check (
  organization_id         int primary key references organization (id),
  status                  text not null default 'in_progress' check (status in ('in_progress','submitted','documents_needed','approved','rejected')),
  legal_name              text not null,
  country_of_registration char(2) not null check (country_of_registration ~ '^[A-Z]{2}$'),
  people                  jsonb not null default '[]',
  documents_needed        text,
  upload_by               date,
  rejection_reason        text,
  updated_by              uuid references console_user (id),
  submitted_at            timestamptz,
  decided_at              timestamptz,
  decided_by              uuid references platform_user (id),
  created_at              timestamptz not null default now(),
  updated_at              timestamptz not null default now()
);
comment on table business_check is
  'One business check per organization. The business edits it while in_progress, documents_needed or rejected and cannot while submitted or approved. people is a list of {full_name, role} for its owners and directors. Staff move it from submitted to documents_needed, approved or rejected.';

create index business_check_status_idx on business_check (status, organization_id);

create table business_check_document (
  id              uuid primary key default uuidv7(),
  organization_id int not null references business_check (organization_id),
  kind            text not null check (kind in ('certificate_of_incorporation','proof_of_address','other')),
  file_name       text not null,
  content_type    text not null check (content_type in ('application/pdf','image/png','image/jpeg')),
  size_bytes      int not null check (size_bytes > 0),
  sha256          text not null,
  object_key      text not null,
  uploaded_by     uuid not null references console_user (id),
  created_at      timestamptz not null default now(),
  removed_at      timestamptz
);
comment on table business_check_document is
  'One file a business uploaded for its business check. The bytes are in the private documents bucket under object_key; content_type is what the service detected from the bytes. A removed row keeps its history and its file is deleted from the bucket.';

create unique index business_check_document_one_live_idx on business_check_document (organization_id, kind, sha256) where removed_at is null;
