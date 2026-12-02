# Example: KMS key + least-privilege service account for openbao-plugin-kms-yc.
#
# This is a starting point, not a deployable module: wire it into your own
# environment (folder, naming, state) and keep the generated SA key out of
# Terraform state where possible (use a Secret manager data source or
# `yc iam key create` + an external secret).

terraform {
  required_providers {
    yandex = {
      source = "yandex-cloud/yandex"
    }
  }
}

variable "folder_id" {
  type = string
}

resource "yandex_kms_symmetric_key" "openbao_unseal" {
  name              = "openbao-unseal"
  description       = "OpenBao auto-unseal key"
  default_algorithm = "AES_256"

  # Rotate key versions yearly. Rotation is transparent for the plugin:
  # ciphertext records its version and KMS picks it on decrypt.
  rotation_period = "8760h"
}

resource "yandex_iam_service_account" "openbao_kms" {
  name        = "openbao-kms-sa"
  description = "OpenBao auto-unseal via Yandex Cloud KMS"
  folder_id   = var.folder_id
}

resource "yandex_kms_symmetric_key_iam_binding" "openbao_encrypter_decrypter" {
  symmetric_key_id = yandex_kms_symmetric_key.openbao_unseal.id
  role             = "kms.keys.encrypterDecrypter"
  members          = ["serviceAccount:${yandex_iam_service_account.openbao_kms.id}"]
}

# Authorized key used when the plugin cannot rely on instance metadata.
resource "yandex_iam_service_account_key" "openbao_kms" {
  service_account_id = yandex_iam_service_account.openbao_kms.id
  description        = "openbao-plugin-kms-yc credentials"
  key_algorithm      = "RSA_2048"
}

output "kms_key_id" {
  value = yandex_kms_symmetric_key.openbao_unseal.id
}

output "service_account_id" {
  value = yandex_iam_service_account.openbao_kms.id
}

output "sa_key_json" {
  value     = yandex_iam_service_account_key.openbao_kms.private_key
  sensitive = true
}
