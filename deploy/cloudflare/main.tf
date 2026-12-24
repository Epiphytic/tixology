terraform {
  required_version = ">= 1.12"

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "5.29.0"
    }
  }

  backend "s3" {
    region                      = "auto"
    use_lockfile                = true
    use_path_style              = true
    skip_credentials_validation = true
    skip_region_validation      = true
    skip_metadata_api_check     = true
    skip_requesting_account_id  = true
    skip_s3_checksum            = true
  }
}

variable "account_id" {
  type        = string
  description = "Cloudflare account ID."
  validation {
    condition     = can(regex("^[a-f0-9]{32}$", var.account_id))
    error_message = "Set a 32-character lowercase hex Cloudflare account ID."
  }
}

variable "zone_id" {
  type        = string
  description = "Cloudflare DNS zone containing the custom hostname."
  validation {
    condition     = can(regex("^[a-f0-9]{32}$", var.zone_id))
    error_message = "Set a 32-character lowercase hex Cloudflare zone ID."
  }
}

variable "hostname" {
  type        = string
  description = "Canonical public DNS hostname for the site."
  validation {
    condition     = length(var.hostname) <= 253 && can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", var.hostname))
    error_message = "Set a lowercase DNS hostname without a scheme, port, path, or trailing dot."
  }
}

variable "worker_name" {
  type        = string
  description = "Unique Worker name within the Cloudflare account."
  validation {
    condition     = can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", var.worker_name))
    error_message = "Set a Worker name of up to 63 lowercase letters, digits, and internal hyphens."
  }
}

variable "cold_root" {
  type        = string
  description = "Nostr deployment cold root public key in lowercase hex."
  validation {
    condition     = can(regex("^[a-f0-9]{64}$", var.cold_root))
    error_message = "Set a 64-character lowercase hex Nostr public key."
  }
}

variable "jwt_config" {
  type        = string
  description = "Optional public JWT verification settings as JSON."
  default     = ""
  validation {
    condition     = var.jwt_config == "" || can(keys(jsondecode(var.jwt_config)))
    error_message = "Set JWT verification configuration to a JSON object or leave it empty."
  }
}

variable "federated_auth_config" {
  type        = string
  description = "Optional public OIDC and SPIFFE verification profiles as JSON."
  default     = ""
  validation {
    condition     = var.federated_auth_config == "" || can(keys(jsondecode(var.federated_auth_config).profiles))
    error_message = "Set federated verification profiles to a JSON object containing profiles or leave it empty."
  }
}

variable "bundle_directory" {
  type        = string
  description = "Directory containing the Worker build and generated onboarding.js."
  default     = "../../crates/worker/build"
}

locals {
  module_types = {
    "onboarding.js" = "application/javascript+module"
    "index.js"      = "application/javascript+module"
    "index_bg.wasm" = "application/wasm"
  }
  plain_text = merge({
    TIXOLOGY_ORIGIN    = "https://${var.hostname}"
    TIXOLOGY_COLD_ROOT = var.cold_root
  }, var.jwt_config != "" ? { TIXOLOGY_JWT_CONFIG = var.jwt_config } : {}, var.federated_auth_config != "" ? { TIXOLOGY_FEDERATED_AUTH_CONFIG = var.federated_auth_config } : {})
}

resource "terraform_data" "worker_identity" {
  triggers_replace = {
    account_id  = var.account_id
    worker_name = var.worker_name
  }
}

resource "cloudflare_worker" "site" {
  account_id = var.account_id
  name       = var.worker_name

  subdomain = {
    enabled          = false
    previews_enabled = false
  }

  lifecycle {
    prevent_destroy      = true
    replace_triggered_by = [terraform_data.worker_identity]
  }
}

resource "cloudflare_worker_version" "site" {
  account_id         = var.account_id
  worker_id          = cloudflare_worker.site.id
  compatibility_date = "2026-07-17"
  main_module        = "onboarding.js"
  deploy             = true

  modules = [for name, content_type in local.module_types : {
    name           = name
    content_type   = content_type
    content_base64 = sensitive(filebase64("${var.bundle_directory}/${name}"))
  }]

  exports = {
    Project = {
      type    = "durable-object"
      storage = "sqlite"
      state   = "created"
    }
  }

  bindings = concat([{
    name       = "PROJECTS"
    type       = "durable_object_namespace"
    class_name = "Project"
    }], [for name, text in local.plain_text : {
    name = name
    type = "plain_text"
    text = text
  }])

  lifecycle {
    create_before_destroy = true
  }
}

resource "cloudflare_workers_custom_domain" "site" {
  account_id       = var.account_id
  zone_id          = var.zone_id
  hostname         = var.hostname
  service          = cloudflare_worker.site.name
  enabled          = true
  previews_enabled = false

  depends_on = [cloudflare_worker_version.site]
}

output "origin" {
  description = "Canonical HTTPS origin for signed requests."
  value       = local.plain_text.TIXOLOGY_ORIGIN
}

output "cold_root" {
  description = "Public cold root recorded in state for safe setup retries."
  value       = var.cold_root
}
