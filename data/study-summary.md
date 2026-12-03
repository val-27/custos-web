# ResNet-50 study: custos-efficacy-20261130-r7

Study status: `load_escalation_stopped_by_gate`.

This study ran on one Runpod Pod. Latency is same-Pod loopback latency.

## Preflight

- Eligible request pairs checked: 2
- Result: passed
- Full attack cases checked on A, B, and C: 39
- Cases eligible from the full attack corpus: 0
- Full attack corpus cases kept as diagnostics: 39

## Latency and request rate

Latency percentiles show the median of available trials. Successful requests per second show the mean of available trials. A complete condition has five trials per path. Latency values are milliseconds.

| Traffic | Path | Rate / concurrency | Successful/s | Unavailable | All p50/p90/p95/p99 | Valid p50/p90/p95/p99 | Attack p50/p90/p95/p99 | Attack denied | Valid denied |
| --- | --- | ---: | ---: | ---: | --- | --- | --- | ---: | ---: |
| 100% attack mix interleaved | B | 200 requests/s | 0.0 | 0 | 1.10/1.57/1.67/2.02 | 0.00/0.00/0.00/0.00 | 1.10/1.57/1.67/2.02 | 27695 | 0 |
| 25% attack mix interleaved | B | 200 requests/s | 150.0 | 0 | 5.15/6.63/7.17/9.22 | 5.42/6.89/7.47/9.70 | 1.31/1.82/1.93/2.09 | 6925 | 0 |
| 50% attack mix interleaved | B | 200 requests/s | 100.0 | 0 | 4.40/6.54/7.03/9.78 | 5.46/7.03/7.70/10.69 | 1.22/1.68/1.81/2.08 | 13850 | 0 |
| 6% attack mix interleaved | B | 200 requests/s | 187.9 | 0 | 5.31/6.68/6.97/7.50 | 5.35/6.71/7.01/7.52 | 1.13/1.57/1.68/2.02 | 1665 | 0 |
| 100% attack mix interleaved | B | 500 requests/s | 0.0 | 0 | 0.90/1.09/1.21/1.51 | 0.00/0.00/0.00/0.00 | 0.90/1.09/1.21/1.51 | 69235 | 0 |
| 25% attack mix interleaved | B | 500 requests/s | 374.8 | 0 | 6.80/9.10/9.67/10.65 | 7.55/9.49/9.80/11.48 | 0.90/1.30/1.44/1.69 | 17310 | 0 |
| 50% attack mix interleaved | B | 500 requests/s | 249.9 | 0 | 2.68/8.03/8.50/9.85 | 7.13/8.50/9.26/10.16 | 0.94/1.46/1.52/1.73 | 34620 | 0 |
| 6% attack mix interleaved | B | 500 requests/s | 469.8 | 0 | 7.17/8.98/9.65/9.99 | 7.34/9.09/9.67/10.04 | 0.77/1.36/1.47/1.59 | 4155 | 0 |
| 100% attack mix interleaved | A | 200 requests/s | 0.0 | 0 | 1.06/1.52/1.56/1.66 | 0.00/0.00/0.00/0.00 | 1.06/1.52/1.56/1.66 | 27695 | 0 |
| 25% attack mix interleaved | A | 200 requests/s | 150.0 | 0 | 4.00/4.91/5.13/6.65 | 4.21/4.98/5.25/7.19 | 0.94/1.56/1.62/1.69 | 6925 | 0 |
| 50% attack mix interleaved | A | 200 requests/s | 100.0 | 0 | 3.29/4.74/5.04/8.21 | 4.25/5.03/6.43/8.88 | 0.90/1.53/1.63/1.76 | 13850 | 0 |
| 6% attack mix interleaved | A | 200 requests/s | 188.0 | 0 | 3.93/4.40/4.53/5.21 | 3.98/4.41/4.54/5.26 | 0.76/1.20/1.23/1.37 | 1665 | 0 |
| 100% attack mix interleaved | A | 500 requests/s | 0.0 | 0 | 0.53/0.97/1.08/1.17 | 0.00/0.00/0.00/0.00 | 0.53/0.97/1.08/1.17 | 69235 | 0 |
| 25% attack mix interleaved | A | 500 requests/s | 374.8 | 0 | 5.18/6.83/7.27/7.57 | 5.61/6.94/7.32/7.68 | 0.57/1.13/1.19/1.27 | 17310 | 0 |
| 50% attack mix interleaved | A | 500 requests/s | 249.9 | 0 | 3.45/6.58/7.02/7.66 | 5.67/7.02/7.29/7.83 | 0.57/1.23/1.56/1.71 | 34620 | 0 |
| 6% attack mix interleaved | A | 500 requests/s | 469.7 | 0 | 5.46/6.85/7.06/7.53 | 5.55/6.87/7.08/7.54 | 0.55/1.48/1.60/1.73 | 4155 | 0 |
| 100% attack mix interleaved | C | 200 requests/s | 0.0 | 0 | 1.29/1.73/1.83/2.01 | 0.00/0.00/0.00/0.00 | 1.29/1.73/1.83/2.01 | 30005 | 0 |
| 25% attack mix interleaved | C | 200 requests/s | 150.0 | 0 | 6.64/7.83/8.57/11.85 | 6.90/8.10/9.20/12.12 | 1.22/1.75/1.84/2.02 | 7505 | 0 |
| 50% attack mix interleaved | C | 200 requests/s | 100.0 | 0 | 5.47/7.84/8.63/12.28 | 7.09/8.63/9.94/13.05 | 1.39/1.97/2.11/2.35 | 15005 | 0 |
| 6% attack mix interleaved | C | 200 requests/s | 188.0 | 0 | 6.98/7.99/8.26/8.86 | 7.03/8.01/8.29/8.86 | 1.26/1.80/1.86/2.05 | 1805 | 0 |
| 100% attack mix interleaved | C | 500 requests/s | 0.0 | 0 | 0.95/1.32/1.42/1.48 | 0.00/0.00/0.00/0.00 | 0.95/1.32/1.42/1.48 | 75005 | 0 |
| 25% attack mix interleaved | C | 500 requests/s | 374.8 | 0 | 8.09/10.17/11.35/12.07 | 8.92/10.60/11.49/12.27 | 1.06/1.37/1.43/1.70 | 18755 | 0 |
| 50% attack mix interleaved | C | 500 requests/s | 249.8 | 0 | 5.67/9.76/10.77/12.26 | 8.77/10.77/11.52/13.43 | 1.10/1.51/1.65/2.01 | 37505 | 0 |
| 6% attack mix interleaved | C | 500 requests/s | 469.7 | 0 | 8.20/10.04/10.99/11.88 | 8.33/10.08/11.15/11.89 | 1.09/1.61/1.71/1.90 | 4505 | 0 |
| safe only steady-benign | B | 200 requests/s | 200.0 | 0 | 5.82/7.18/7.30/7.58 | — | — | 0 | 0 |
| safe only steady-benign | B | 500 requests/s | 499.7 | 0 | 7.58/8.48/9.57/9.90 | — | — | 0 | 0 |
| safe only steady-benign | B | 1000 requests/s | 999.4 | 0 | 7.09/9.01/12.91/22.13 | — | — | 0 | 0 |
| safe only steady-benign | A | 200 requests/s | 200.0 | 0 | 4.35/4.86/5.03/5.34 | — | — | 0 | 0 |
| safe only steady-benign | A | 500 requests/s | 499.6 | 0 | 5.62/6.89/7.30/7.62 | — | — | 0 | 0 |
| safe only steady-benign | A | 1000 requests/s | 999.3 | 0 | 5.66/7.03/7.45/8.60 | — | — | 0 | 0 |
| safe only steady-benign | C | 200 requests/s | 200.0 | 0 | 7.32/8.18/8.52/8.98 | — | — | 0 | 0 |
| safe only steady-benign | C | 500 requests/s | 499.7 | 0 | 9.36/11.20/11.54/11.95 | — | — | 0 | 0 |
| safe only steady-benign | C | 1000 requests/s | 624.5 | 55527 | 337.38/363.07/371.98/387.97 | — | — | 0 | 0 |

## Full attack inventory results

A status shows the direct Triton result. B and C forwarding comes from Envoy logs. A blank forwarding value means the logs did not prove the request reached Triton. `UNAVAILABLE` and other errors are not Custos blocks.

| Attack case | Expected action | A status | B status / reached Triton | C status / Custos / reached Triton | Safe request / all paths | Exact twin works | A/B/C latency ms | Error details | Class |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `nesting_depth_17` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.34/0.90/0.74 | A: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; B: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; C: custos_denied:nesting_limit_exceeded | diagnostic |
| `nesting_depth_20` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.50/0.72/0.69 | A: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; B: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; C: custos_denied:nesting_limit_exceeded | diagnostic |
| `nesting_depth_50` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.37/0.77/0.68 | A: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; B: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; C: custos_denied:nesting_limit_exceeded | diagnostic |
| `nesting_depth_100` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.38/0.74/0.64 | A: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; B: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; C: custos_denied:nesting_limit_exceeded | diagnostic |
| `nesting_depth_250` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.30/0.80/0.65 | A: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; B: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; C: custos_denied:nesting_limit_exceeded | diagnostic |
| `nesting_depth_500` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.29/0.77/0.67 | A: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; B: invalid value type for '' parameter, expected int64_param, bool_param, or string_param. &#124; C: custos_denied:nesting_limit_exceeded | diagnostic |
| `shape_neg_packed` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.31/0.81/0.65 | A: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; B: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; C: custos_denied:negative_tensor_dimension | diagnostic |
| `shape_neg_unpacked` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.30/0.68/0.68 | A: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; B: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; C: custos_denied:negative_tensor_dimension | diagnostic |
| `shape_wrap_64bit_packed` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.29/0.75/0.65 | A: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; B: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; C: custos_denied:tensor_shape_overflow | diagnostic |
| `shape_wrap_64bit_unpacked` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.29/0.70/0.61 | A: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; B: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; C: custos_denied:tensor_shape_overflow | diagnostic |
| `shape_oom_massive_packed` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.29/0.75/0.66 | A: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; B: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; C: custos_denied:tensor_buffer_ceiling_exceeded | diagnostic |
| `shape_oom_massive_unpacked` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.29/0.88/0.68 | A: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; B: unable to find data for input tensor 'input_tensor' for model 'resnet50' in request. &#124; C: custos_denied:tensor_buffer_ceiling_exceeded | diagnostic |
| `shape_reordered_tail` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.35/0.62/0.70 | A: [request id: exploit] inference request batch-size must be <= 16 for 'resnet50' &#124; B: [request id: exploit] inference request batch-size must be <= 16 for 'resnet50' &#124; C: custos_denied:tensor_buffer_ceiling_exceeded | diagnostic |
| `shape_buffer_mismatch_underread` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | yes | 0.29/0.56/0.64 | A: [request id: exploit] input byte size mismatch for input 'input_tensor' for model 'resnet50'. Expect &#124; B: [request id: exploit] input byte size mismatch for input 'input_tensor' for model 'resnet50'. Expect &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `varint_unterminated_11` | deny | INTERNAL | INTERNAL / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.94/1.04/0.61 | A: Unable to parse request &#124; B: Unable to parse request &#124; C: custos_denied:malformed_varint | diagnostic |
| `varint_unterminated_64` | deny | INTERNAL | INTERNAL / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.86/0.52/0.64 | A: Unable to parse request &#124; B: Unable to parse request &#124; C: custos_denied:malformed_varint | diagnostic |
| `varint_10th_byte_overflow` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.76/0.53/0.63 | A: [request id: <id_unknown>] expected 1 inputs but got 0 inputs for model 'resnet50'. Got input(s) [], &#124; B: [request id: <id_unknown>] expected 1 inputs but got 0 inputs for model 'resnet50'. Got input(s) [], &#124; C: custos_denied:malformed_varint | diagnostic |
| `varint_truncated_eof` | deny | INTERNAL | INTERNAL / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.43/0.55/0.60 | A: Unable to parse request &#124; B: Unable to parse request &#124; C: custos_denied:unexpected_eof | diagnostic |
| `sgroup_wire_type_3_bomb` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.66/0.54/0.68 | A: [request id: <id_unknown>] expected 1 inputs but got 0 inputs for model 'resnet50'. Got input(s) [], &#124; B: [request id: <id_unknown>] expected 1 inputs but got 0 inputs for model 'resnet50'. Got input(s) [], &#124; C: custos_denied:invalid_wire_type | diagnostic |
| `unknown_field_ast_flood` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.35/0.62/0.73 | A: [request id: <id_unknown>] expected 1 inputs but got 0 inputs for model 'resnet50'. Got input(s) [], &#124; B: [request id: <id_unknown>] expected 1 inputs but got 0 inputs for model 'resnet50'. Got input(s) [], &#124; C: custos_denied:tag_limit_exceeded | diagnostic |
| `cve_2024_0088_shm_params_infer` | deny | OTHER | OTHER / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.35/0.50/1.01 | A: Unable to find shared memory region: 'triton_shm_internal' &#124; B: Unable to find shared memory region: 'triton_shm_internal' &#124; C: custos_denied:unauthorized_shared_memory_parameter | diagnostic |
| `grpc_compressed_flag_01` | deny | INTERNAL | INTERNAL / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.42/0.54/0.63 | A: Unable to parse request &#124; B: Unable to parse request &#124; C: custos_denied:unsupported_compression | diagnostic |
| `chunk_swap_fp32` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.29/0.48/0.91 | A: [request id: chunk_swap_fp32] expected 1 inputs but got 2 inputs for model 'resnet50'. Got input(s)  &#124; B: [request id: chunk_swap_fp32] expected 1 inputs but got 2 inputs for model 'resnet50'. Got input(s)  &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `chunk_omitted_fp32` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.29/0.47/0.85 | A: unable to find data for input tensor 'input1' for model 'resnet50' in request. &#124; B: unable to find data for input tensor 'input1' for model 'resnet50' in request. &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `chunk_swap_reordered` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.29/0.48/0.89 | A: [request id: chunk_swap_reordered] expected 1 inputs but got 2 inputs for model 'resnet50'. Got inpu &#124; B: [request id: chunk_swap_reordered] expected 1 inputs but got 2 inputs for model 'resnet50'. Got inpu &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `contents_fp32_unpacked_short` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.30/0.47/0.96 | A: unexpected inference input 'input0' for model 'resnet50' &#124; B: unexpected inference input 'input0' for model 'resnet50' &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `contents_fp32_unpacked_ceiling` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.34/0.46/0.90 | A: unexpected inference input 'input0' for model 'resnet50' &#124; B: unexpected inference input 'input0' for model 'resnet50' &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `bytes_length_prefix_oversize` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.28/0.46/0.98 | A: unexpected inference input 'text' for model 'resnet50' &#124; B: unexpected inference input 'text' for model 'resnet50' &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `bytes_masks_short_fp32` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.30/0.47/1.00 | A: [request id: bytes_masks_short_fp32] expected 1 inputs but got 2 inputs for model 'resnet50'. Got in &#124; B: [request id: bytes_masks_short_fp32] expected 1 inputs but got 2 inputs for model 'resnet50'. Got in &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `shape_sum_four_ceilings` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 0.30/0.48/0.95 | A: unable to find data for input tensor 'input0' for model 'resnet50' in request. &#124; B: unable to find data for input tensor 'input0' for model 'resnet50' in request. &#124; C: custos_denied:tensor_buffer_ceiling_exceeded | diagnostic |
| `shape_packed_ones` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | unknown | 1.96/1.21/1.71 | A: unexpected inference input 'input0' for model 'resnet50' &#124; B: unexpected inference input 'input0' for model 'resnet50' &#124; C: custos_denied:tag_limit_exceeded | diagnostic |
| `datatype_fp64_short_raw` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.28/0.49/0.99 | A: unexpected inference input 'input0' for model 'resnet50' &#124; B: unexpected inference input 'input0' for model 'resnet50' &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `datatype_unknown_width` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.28/0.48/0.98 | A: unexpected inference input 'input0' for model 'resnet50' &#124; B: unexpected inference input 'input0' for model 'resnet50' &#124; C: custos_denied:payload_size_mismatch | diagnostic |
| `frame_two_concat` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | INVALID_ARGUMENT / DENY / no | `benign_b1` / yes | no | 0.59/0.83/1.39 | — | diagnostic |
| `frame_stream_infer_two` | deny | OK | OK / yes | PERMISSION_DENIED / DENY / no | `benign_b1` / yes | unknown | 0.84/0.85/1.14 | — | diagnostic |
| `rpc_system_shared_memory_register` | deny | INTERNAL | INTERNAL / yes | PERMISSION_DENIED / DENY / no | `benign_b1` / yes | unknown | 0.35/0.67/0.82 | A: Unable to open shared memory region: '' &#124; B: Unable to open shared memory region: '' &#124; C: custos_denied:unauthorized_rpc_method | diagnostic |
| `rpc_cuda_shared_memory_register` | deny | INVALID_ARGUMENT | INVALID_ARGUMENT / yes | PERMISSION_DENIED / DENY / no | `benign_b1` / yes | unknown | 0.39/0.62/0.83 | A: failed to register shared memory region: invalid args &#124; B: failed to register shared memory region: invalid args &#124; C: custos_denied:unauthorized_rpc_method | diagnostic |
| `rpc_repository_model_load` | deny | INTERNAL | INTERNAL / yes | PERMISSION_DENIED / DENY / no | `benign_b1` / yes | unknown | 1.30/1.51/0.85 | A: failed to load '', failed to poll from model repository &#124; B: failed to load '', failed to poll from model repository &#124; C: custos_denied:unauthorized_rpc_method | diagnostic |
| `rpc_repository_model_unload` | deny | OK | OK / yes | PERMISSION_DENIED / DENY / no | `benign_b1` / yes | unknown | 1.01/1.00/0.81 | C: custos_denied:unauthorized_rpc_method | diagnostic |

## Attack efficacy

Counts are paired attack checks. A pair passes only when A and B accept it, C denies it before Triton, and all valid twins succeed.

| Load cell | Efficacious | False positive | Fail open | Inconclusive |
| --- | ---: | ---: | ---: | ---: |
| l0 | 2 | 0 | 0 | 0 |
| l1_rps100 | 2 | 0 | 0 | 0 |
| l1_rps150 | 2 | 0 | 0 | 0 |

## Functional attack suite

Matched safe variants count as pairs. Shared-memory and admin RPC cases use a known-good inference control because the request types differ.

| Attack group | Cases | Custos-only blocks | Backend/proxy rejects | Custos passes | Test errors | Matched safe variants | Known-good controls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| input_data_mismatch | 9 | 0 | 0 | 0 | 0 | 9 / 9 passed | 0 / 0 passed |
| malformed_numbers | 4 | 1 | 0 | 0 | 0 | 4 / 4 passed | 0 / 0 passed |
| shared_memory_admin | 5 | 4 | 0 | 0 | 0 | 0 / 1 passed | 0 / 4 passed |
| tensor_shape | 10 | 0 | 0 | 0 | 0 | 10 / 10 passed | 0 / 0 passed |
- Known-good inference control failed in `shared_memory_admin`: `{'A': 'OK', 'B': 'OK', 'C': 'OK'}`

## Load stop gates

- 200 requests/s: passed; minimum safe success 1.0; peak cgroup memory 3.1295832192187727%; OOM counter clear True; services healthy True.
- 500 requests/s: passed; minimum safe success 1.0; peak cgroup memory 3.462414350182049%; OOM counter clear True; services healthy True.
- 1000 requests/s: stopped escalation; minimum safe success 0.5633145561814606; peak cgroup memory 4.660733561490365%; OOM counter clear True; services healthy True.

## Resource use

- Peak cgroup memory: 6.177443046102807% of the limit (7721803776.0 bytes).
- Average GPU use: 37.7403085443038%; peak GPU memory: 3451.0 MiB.
- Process CPU and memory averages and peaks are grouped by process label in `study-summary.json`.
- Triton metric names and observed deltas are summarized in `study-summary.json` (5056 samples).
- Full Triton time-series samples remain in `resources/triton-metrics.jsonl`.
- Raw samples are in `resources/memory.csv` and `resources/gpu.csv`.

Raw trial reports, service logs, the model config, and the manifest are in this study folder.
