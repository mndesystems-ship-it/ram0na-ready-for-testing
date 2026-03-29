# RAM0NA SSG_V1 Normalization Rules

## 1. Action Normalization
The `action` field must be preserved exactly as it appears in the `Ram0naRequest`. Valid values: `TRAIN`, `EVAL`, `SIMULATE`. Any other value triggers `SSG_NORMALIZATION_FAILURE`.

## 2. Container Prefix Normalization
The `container_image` string is parsed to extract the registry and the primary namespace/repository segment.
- **Rule**: `host` + `/` + `first_path_segment`.
- **Parsing**: Split by `/`. If less than 2 segments are found, normalization fails.
- **Example**: `ghcr.io/mnde-systems/model:v1` -> `ghcr.io/mnde-systems`.
- **Security**: Max input length is 512 bytes.

## 3. GPU Class Mapping
GPU types are mapped to frozen classes based on their architecture family.
- **H_CLASS**: `H100`, `H200`
- **A_CLASS**: `A100`, `A40`
- **L_CLASS**: `L40`, `L4`
- **T_CLASS**: `T4`
- **UNKNOWN_CLASS**: Any other value.

## 4. Region Class Mapping
Regions are categorized by geographic footprint.
- **US**: Starts with `us-`
- **EU**: Starts with `eu-`
- **APAC**: Starts with `ap-`
- **OTHER**: All other values, including unknown region strings.

## 5. Numeric Bucketing Rules

### 5.1 GPU Count Bucket
| Value | Bucket String |
| :--- | :--- |
| 1 | `1` |
| 2 | `2` |
| 3 to 4 | `3_4` |
| 5 to 8 | `5_8` |
| 9 to 16 | `9_16` |
| 17 or more | `17_PLUS` |

### 5.2 Runtime Bucket (Minutes)
| Value | Bucket String |
| :--- | :--- |
| 0 to 5 | `0_5` |
| 6 to 15 | `6_15` |
| 16 to 30 | `16_30` |
| 31 to 60 | `31_60` |
| 61 to 120 | `61_120` |
| 121 to 240 | `121_240` |
| 241 or more | `241_PLUS` |

### 5.3 Budget Bucket (USD)
| Value | Bucket String |
| :--- | :--- |
| 0.00 to 10.00 | `0_10` |
| 10.01 to 50.00 | `11_50` |
| 50.01 to 200.00 | `51_200` |
| 200.01 to 1000.00 | `201_1000` |
| 1000.01 or more | `1001_PLUS` |

### 5.4 Dataset Count Bucket
| Value | Bucket String |
| :--- | :--- |
| 0 | `0` |
| 1 | `1` |
| 2 to 3 | `2_3` |
| 4 to 7 | `4_7` |
| 8 or more | `8_PLUS` |
