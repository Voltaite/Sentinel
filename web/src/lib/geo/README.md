# Sentinel 共享地理数据模块

本目录包含不依赖 DOM/浏览器 API 的纯函数与静态数据，供大屏、告警详情等页面共用，
可直接用 node 环境下的 Vitest 测试。

## 国家坐标与中文名表（`countries.ts`）

- 来源：Natural Earth 1:10m Admin 0 Countries（`ne_10m_admin_0_countries`），
  https://github.com/nvkelso/natural-earth-vector （`geojson/ne_10m_admin_0_countries.geojson`）。
- 许可：Natural Earth 数据为 public domain，可自由使用、修改和分发，无需署名。
- 取值字段：
  - `ISO_A2_EH`：ISO 3166-1 alpha-2 代码（含争议地区备用代码，如 `TW`、`FR`、`KZ`）。
  - `NAME_ZH`：Natural Earth 自带中文名称。
  - `LABEL_Y` / `LABEL_X`：Natural Earth 的标注点，作为 `lat` / `lng`。
- 生成日期：2026-12-23。
- 生成后人工调整：
  - 简化大屏展示用的中文名：`CN=中国`、`KP=朝鲜`、`KR=韩国`、`TW=台湾`。
  - Natural Earth 该版本缺少的 11 个 ISO 代码（`BQ`、`BV`、`CC`、`CX`、`GF`、`GP`、`MQ`、`RE`、`SJ`、`TK`、`YT`）按近似质心手工补齐；`XK` 来自 Natural Earth 原始数据。
  - 同一代码被多个属地复用（如 `AU`、`FR`、`KZ`、`BR`）时，只保留 `ISO_A2` 与 `ISO_A2_EH` 一致的本土要素。

当前共 250 个有效代码（249 个 ISO 3166-1 alpha-2 代码加 `XK`），条目按代码排序。

## 查询函数（`country.ts`）

- `countryGeo(code)`：返回国家条目（含中文名与质心），空值、未知代码与占位代码返回
  `undefined`。
- `countryNameZh(code)`：返回中文名；空值返回 `未知`，未知代码回退规范化后的代码本身
  （大屏既有行为）。
