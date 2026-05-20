# Config Rules — control mapping

| Rule | CIS AWS v3 | NIST CSF v2 | NIST 800-53 Rev 5 |
|---|---|---|---|
| s3-bucket-public-read-prohibited | 2.1.5 | PR.DS-05, PR.AC-05 | AC-3, AC-4, AC-6 |
| s3-bucket-public-write-prohibited | 2.1.5 | PR.DS-05, PR.AC-05 | AC-3, AC-4, AC-6 |
| s3-bucket-server-side-encryption-enabled | 2.1.1 | PR.DS-01 | SC-13, SC-28 |
| s3-bucket-ssl-requests-only | 2.1.2 | PR.DS-02 | SC-8, SC-13 |
| ec2-imdsv2-check | 5.6 | PR.AC-04, PR.IR-01 | AC-3, AC-6, SC-7 |
| encrypted-volumes | 2.2.1 | PR.DS-01 | SC-13, SC-28 |
| ec2-ebs-encryption-by-default | 2.2.1 | PR.DS-01 | SC-13, SC-28 |
| rds-storage-encrypted | 2.3.1 | PR.DS-01 | SC-13, SC-28 |
| rds-instance-public-access-check | — | PR.DS-05, PR.AC-05 | AC-3, AC-4 |
| iam-root-access-key-check | 1.4 | PR.AC-01, PR.AC-04 | AC-2, AC-3 |
| iam-password-policy | 1.5–1.11 | PR.AC-01 | IA-5 |
| iam-user-mfa-enabled | 1.10, 1.12 | PR.AC-07 | IA-2 |
| access-keys-rotated | 1.14 | PR.AC-01 | IA-5 |
| cloudtrail-enabled | 3.1 | DE.CM-01, PR.PT-01 | AU-2, AU-12 |
| cloud-trail-log-file-validation-enabled | 3.2 | PR.DS-06 | AU-9 |
| cloud-trail-encryption-enabled | 3.7 | PR.DS-01, PR.PT-01 | AU-9, SC-13 |
| cloudtrail-s3-dataevents-enabled | 3.11 | DE.CM-01 | AU-2, AU-12 |
| vpc-sg-open-only-to-authorized-ports | 5.2, 5.3 | PR.AC-05, PR.IR-01 | AC-3, SC-7 |
| guardduty-enabled-centralized | 4.16 | DE.CM-01, DE.AE-02 | SI-4 |
| securityhub-enabled | — | DE.CM-01, RS.AN-01 | CA-7, SI-4 |
| eks-secrets-encrypted | — | PR.DS-01 | SC-13, SC-28 |
