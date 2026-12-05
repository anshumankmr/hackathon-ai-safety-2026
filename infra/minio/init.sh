#!/bin/sh
set -eu
mc alias set local http://minio:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null
for bucket in model-weights training-datasets model-checkpoints audit-artifacts backups; do
  mc mb --ignore-existing "local/$bucket"
  mc anonymous set none "local/$bucket"
  mc version enable "local/$bucket"
done
for user in inference registry trainer auditor backup researcher; do
  mc admin policy create local "lab-$user" "/policies/$user.json"
  mc admin user add local "lab-$user" "synthetic-$user-storage-2026"
  mc admin policy attach local "lab-$user" --user "lab-$user"
done
