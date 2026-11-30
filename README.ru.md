# aes-mips

[English](README.md)

Copyright (C) 2026 Denis Iurev &lt;denis.yuriev@icloud.com&gt;

Программный AES для MIPS32r2. Модуль ядра `aes-mips` (`CONFIG_CRYPTO_AES_MIPS32R2`), [GPL-2.0](LICENSE) (см. также [COPYING](COPYING)).

Код написан и проверен под ядро Linux 6.18

Регистрирует 
- `cipher` ( priority 200 )
  - `aes` / `aes-mips`
- `skcipher` ( priority 300 )
  - `ecb(aes)` / `ecb-aes-mips`
  - `cbc(aes)` / `cbc-aes-mips`
  - `ctr(aes)` / `ctr-aes-mips`
- `AEAD` ( priority 400 )
  - `gcm(aes)` / `gcm-aes-mips`
  - `ccm(aes)` / `ccm-aes-mips`

Реализация AES — Gladman T-tables в ассемблере; есть little-endian (`mipsel/`) и big-endian (`mips/`).

Размер таблицы GHASH выбирается один раз при загрузке: гонка около одной секунды между умножителями 8 КиБ и 16 КиБ. Если выделить память не удалось, остаётся 16 КиБ.

Небольшая оптимизация последнего раунда AES на DSPr1 (`LBUX`), если ASE есть на CPU.

Исходники рассчитаны на `arch/mips/crypto/` в дереве ядра. `Makefile` и `Kconfig` — in-tree.

Первый стенд — TP-Link Archer C6U v1, MediaTek MT7621 (MIPS 1004Kc, little-endian).

Второй стенд — MikroTik RB951Ui-2HnD, Atheros AR9344 (MIPS 74Kc, big-endian).

Матрица обоих порядков байт — qemu (`-M malta -cpu 24Kc`).

## OpenWrt

Модуля нет в дереве OpenWrt.

Этот репозиторий — внешний фид. Пакет появится в `make menuconfig` только для следующих типов CPU OpenWrt: `4kec`, `24kc`, `34kc`, `74kc`, `1004kc`, `mips32r2`.

1. В `feeds.conf` (в имени ленты нельзя `-`):

       src-git aes_mips https://github.com/denisyuriev/aes-mips.git

2. `./scripts/feeds update aes_mips`
3. `./scripts/feeds install -p aes_mips -a`
4. Выбрать цель MIPS32r2.
5. Kernel modules → Cryptographic API modules → `kmod-crypto-aes-mips` в `<*>`.
6. Собрать образ как обычно.

`<*>` кладёт `aes-mips.ko` в образ. Модуль загружается при старте. В `/proc/crypto` появляются `aes-mips`, `ecb-aes-mips`, `cbc-aes-mips`, `ctr-aes-mips`, `gcm-aes-mips` и `ccm-aes-mips`.

## Скорость

`generic` — дефолтный модуль AES ядра;
`aes-mips` — этот модуль.
ECB, CBC, CTR и CCM — три прогона, медиана. GCM — шесть прогонов, медиана. OpenVPN — три прогона, медиана.

### `tcrypt` (МБ/с)

Шифрование. ECB/CBC — блок 1424 байт; CTR/GCM/CCM — блок 1420 байт.

<table>
<thead>
<tr>
<th rowspan="2"></th>
<th colspan="3" align="center">MT7621 (1004Kc)</th>
<th colspan="3" align="center">AR9344 (74Kc)</th>
</tr>
<tr>
<th align="right">generic</th>
<th align="right">aes-mips</th>
<th align="right">Δ</th>
<th align="right">generic</th>
<th align="right">aes-mips</th>
<th align="right">Δ</th>
</tr>
</thead>
<tbody>
<tr><td>AES-128-ECB</td><td align="right">15,2</td><td align="right">21,5</td><td align="right">+41%</td><td align="right">11,9</td><td align="right">20,9</td><td align="right">+76%</td></tr>
<tr><td>AES-192-ECB</td><td align="right">12,8</td><td align="right">17,9</td><td align="right">+40%</td><td align="right">10,2</td><td align="right">17,6</td><td align="right">+72%</td></tr>
<tr><td>AES-256-ECB</td><td align="right">11,1</td><td align="right">15,4</td><td align="right">+39%</td><td align="right">8,9</td><td align="right">15,1</td><td align="right">+70%</td></tr>
<tr><td>AES-128-CBC</td><td align="right">13,0</td><td align="right">21,3</td><td align="right">+64%</td><td align="right">10,3</td><td align="right">20,7</td><td align="right">+100%</td></tr>
<tr><td>AES-192-CBC</td><td align="right">11,2</td><td align="right">17,8</td><td align="right">+59%</td><td align="right">9,0</td><td align="right">17,4</td><td align="right">+94%</td></tr>
<tr><td>AES-256-CBC</td><td align="right">9,9</td><td align="right">15,3</td><td align="right">+55%</td><td align="right">8,0</td><td align="right">15,0</td><td align="right">+87%</td></tr>
<tr><td>AES-128-CTR</td><td align="right">13,6</td><td align="right">25,1</td><td align="right">+84%</td><td align="right">10,8</td><td align="right">24,3</td><td align="right">+124%</td></tr>
<tr><td>AES-192-CTR</td><td align="right">11,7</td><td align="right">20,4</td><td align="right">+75%</td><td align="right">9,4</td><td align="right">19,8</td><td align="right">+112%</td></tr>
<tr><td>AES-256-CTR</td><td align="right">10,2</td><td align="right">17,2</td><td align="right">+68%</td><td align="right">8,3</td><td align="right">16,8</td><td align="right">+102%</td></tr>
<tr><td>AES-128-GCM</td><td align="right">7,4</td><td align="right">17,7</td><td align="right">+139%</td><td align="right">6,9</td><td align="right">15,4</td><td align="right">+123%</td></tr>
<tr><td>AES-192-GCM</td><td align="right">6,8</td><td align="right">15,2</td><td align="right">+125%</td><td align="right">6,3</td><td align="right">13,6</td><td align="right">+117%</td></tr>
<tr><td>AES-256-GCM</td><td align="right">6,3</td><td align="right">13,3</td><td align="right">+113%</td><td align="right">5,8</td><td align="right">11,9</td><td align="right">+106%</td></tr>
<tr><td>AES-128-CCM (<code>rfc4309</code>)</td><td align="right">6,5</td><td align="right">11,1</td><td align="right">+70%</td><td align="right">5,4</td><td align="right">10,6</td><td align="right">+97%</td></tr>
</tbody>
</table>

### OpenVPN DCO (AES-128-GCM)

iperf3 TCP, три прогона по 10 секунд, Мбит/с.

`send` — шифрование на роутере;
`reverse` — расшифрование на роутере.

`generic` — дефолтный модуль AES ядра;
`aes-mips` — этот модуль.

<table>
<thead>
<tr>
<th rowspan="2"></th>
<th colspan="3" align="center">MT7621 (1004Kc)</th>
<th colspan="3" align="center">AR9344 (74Kc)</th>
</tr>
<tr>
<th align="right">generic</th>
<th align="right">aes-mips</th>
<th align="right">Δ</th>
<th align="right">generic</th>
<th align="right">aes-mips</th>
<th align="right">Δ</th>
</tr>
</thead>
<tbody>
<tr><td>reverse</td><td align="right">42,5</td><td align="right">76,4</td><td align="right">+80%</td><td align="right">39,3</td><td align="right">58,9</td><td align="right">+50%</td></tr>
<tr><td>send</td><td align="right">33,4</td><td align="right">54,3</td><td align="right">+63%</td><td align="right">25,5</td><td align="right">35,8</td><td align="right">+40%</td></tr>
</tbody>
</table>
