# 批量回放汇总

| 用例 | 连接终态 | 首个失败 | ED 交付/隔离 | 一致更新 |
| --- | --- | --- | --- | --- |
| `01_ticket_cross_protocol.json` | C1=COMPLETED_FULL_AFTER_RESUME_FAILURE | C1:TICKET_ALPN_MISMATCH@seq2 | 0/1 | 0 |
| `02_full_handshake_fallback.json` | C1=COMPLETED_FULL_AFTER_RESUME_FAILURE | C1:TICKET_CONFIG_DIGEST_MISMATCH@seq2 | 0/0 | 0 |
| `03_ticket_contention.json` | C1=EARLY_DATA_DELIVERED; C2=FAILED | C2:TICKET_REPLAY_IN_FLIGHT@seq6 | 1/1 | 1 |
| `04_two_connection_crosscheck.json` | C-A=COMPLETED_FULL_HANDSHAKE; C-B=EARLY_DATA_DELIVERED | 无 | 1/0 | 1 |
| `05_failure_matrix.json` | C-D=FAILED; C-E=FAILED; C-F=FAILED; C-G=FAILED | C-D:SEL_CIPHER_BELOW_MIN@seq2; C-E:CERT_INVALID@seq8; C-F:FINISHED_PROOF_INVALID_CLIENT@seq16; C-G:TICKET_REPLAY_CONSUMED@seq18 | 0/0 | 0 |
