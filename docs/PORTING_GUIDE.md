# Портирование Honor MediaTek: разбор репозитория и практический гайд

> **База:** ветка `freebuff/4b048ab82570c8eef9776e14`, коммит `047c9cc` от 2026-12-18,
> версия ядра и пакета `0.1.0`. Гайд описывает **фактическое поведение кода**, а не
> только текст README.
>
> **Граница проверки:** в этом окружении нет `cargo`, `flutter`, `adb` и собранного
> бинарника. Анализ сделан по исходникам, lock-файлам, git-истории, а также по
> независимой проверке заголовков и SHA-256 фикстур через Python. Команды сборки,
> `cargo test` и проверки на живом телефоне в рамках подготовки гайда **не
> запускались**. Перед применением на устройстве выполните проверки из раздела 7.

## 0. Коротко для портирующего

1. Разблокировка меняет **только LK** (`lk_a` и `lk_b`), точнее — кэшированное
   поле FB unlockstate. Это не постоянная смена OEM/TEE-записи `USER LockState`.
2. Новое устройство добавляется в три слоя:
   - **модель** — `is_honor90_lite()` в `core/src/device.rs`;
   - **прошивка LK** — `FpVariant`, `PatchRecipe`, `all_recipes()`, `identify()`,
     `patch()` или отдельная функция для multi-site в `core/src/lk.rs`;
   - **интерфейс и CLI** — `--variant` в CLI, таблица в README, тесты.
3. Прошивка определяется **по байтам LK**, а не по названию модели или версии
   MagicOS. Неизвестный LK отвергается. Не ослабляйте эту проверку.
4. Пакет поддержки — это **чтение LK через временный root**, а не запись разделов.
   Но сам запуск DFRoot меняет `persist.log.tag`, ставит и запускает APK.
5. Пакет может сохраниться **без дампов LK**, если root не получен. Успешный ответ
   команды ещё не значит, что `lk_a.bin` и `lk_b.bin` есть. Проверяйте
   `manifest.json`.
6. Офлайн-команда `patch-lk` для single-site **не делает re-sign cert2**. Полный
   образ с переподписанным cert2 получается только в `unlock::execute()`.
7. Автоматического отката нет. При ошибке записи или readback инструмент
   останавливается и оставляет резервные копии, но сам ничего не восстанавливает.
8. `mtk-re-tools/` — исследовательские материалы по TXWIN. Рабочего эксплуата в
   репозитории нет, а часть адресов в старых заметках устарела.

---

## 1. Что именно делает разблокировка

### 1.1. Термины

| Термин | Значение в этом проекте |
|---|---|
| LK | Little Kernel, загрузчик MediaTek. Лежит в разделах `lk_a` и `lk_b`. |
| FB unlockstate | Поле в структуре LK, которое fastboot показывает как `FB LockState`. Патч заставляет его быть `1` (`UNLOCKED`). |
| `USER LockState` | Постоянная запись OEM/TEE. Патч LK её не меняет. |
| `seccfg` | Раздел политики безопасности. Инструмент его **не пишет**. |
| `cert2` | Сертификат/хеши раздела внутри контейнера LK. После изменения кода старые хеши не сходятся, поэтому выполняется override. |
| DFRoot | Сторонний APK для временного root. Пользователь нажимает «Launch root», после чего команды идут через `/data/local/tmp/cmd` и `/data/local/tmp/out`. |
| A/B slots | Два слота загрузчика. Инструмент читает, проверяет и при необходимости пишет оба. |

### 1.2. Поддерживаемые прошивки

Источник значений — `core/src/lk.rs` (`all_recipes()`, `LDY_*`, `patch_ldy()`).

| Вариант (`FpVariant`) | Устройства и условие по модели | Прошивка | Архитектура | Патч |
|---|---|---|---|---|
| `Magicos71` | Honor 90 Lite: `CRT-N*`, `HNCRT-M*`, строка содержит `90 LITE` | MagicOS 7.1, пример `C431E2R2P2` | ARM Thumb-2 | 1 место: файл `0x403c4`, `ff f7 b2 ff` → `01 20 00 bf` |
| `Magicos9` | те же устройства Honor 90 Lite | MagicOS 9, пример `C431E9R2P3` | ARM Thumb-2 | 1 место: файл `0x4acc0`, `05 46 40 b3` → `01 25 00 bf` |
| `Magicos10Jdy` | Honor X6b: `JDY-L*`, `HNJDY-M*`, строка содержит `X6B`; Honor X5c Plus: `NLA-LX2P`, `HNNLA-M` | MagicOS 9/10; X6b — `10.0.0.175C636E5R2P1`, NLA-LX2P — `9.0.0.294(C185E7R103P1)` | ARM Thumb-2 | 1 место по `SIG_10_JDY`: JDY `0x4cd90`, NLA-LX2P `0x4c874`; `05 46 40 b3` → `01 25 00 bf` |
| `Magicos10Ldy` | Magic8 Pro Air: `LDY-AN00*`, `HNLDY-M*` | MagicOS 10 | AArch64 | 8 мест + CERT2 hash-override |

Название функции `is_honor90_lite()` историческое: сейчас она проверяет все четыре
семейства. Это не строгий whitelist: используются префиксы и подстроки. Например,
любая модель с `X6B` в строке пройдёт проверку модели. Поэтому вторая линия
защиты — совпадение байтов LK — обязательна. `NLA-LX2P` попадает в рецепт
`Magicos10Jdy`, потому что совпала сигнатура, а не потому что это «тот же X6b»:
смещение патча у NLA-LX2P другое (`0x4c874`) и находится поиском сигнатуры.

### 1.3. Single-site рецепты: что означают байты

Для `Magicos71` сигнатура `SIG_71` (12 байт) начинается прямо с места патча:

```text
ff f7 b2 ff  ->  01 20 00 bf   ; BL -> MOVS R0, #1 ; NOP
05 46 80 b1  c4 f8 04 51        ; контекст: MOV R5, R0 ; CBZ R0, ... ; STR R5, [R4, #4]
```

Для `Magicos9` сигнатура `SIG_9` (12 байт) включает 4 байта перед местом патча:

```text
ff f7 ae ff              ; BL (контекст)
05 46 40 b3  ->  01 25 00 bf   ; MOV R5, R0 ; CBZ R0 -> MOVS R5, #1 ; NOP
c4 f8 04 51              ; STR R5, [R4, #4] — запись поля +0x104
```

Для `Magicos10Jdy` сигнатура длиннее на два байта: после `05 46 40 b3` идёт
`00 26` (`MOVS R6, #0`), затем тот же `c4 f8 04 51`. Место патча то же
смещение внутри сигнатуры — 4.

Смысл один: не дать ветвлению пропустить запись и записать в кэш FB unlockstate
единицу. Это меняет **отчётность загрузчика**, а не постоянную блокировку.

### 1.4. Multi-site рецепт LDY-AN00

Патчи применяются к полному файлу LK по absolute file offsets:

| № | Offset | Замена (hex) | Комментарий в коде |
|---:|---:|---|---|
| 1 | `0x156a4` | `20 00 80 52` | `mov w0, #1`; исходный якорь `b8 ff ff 97` |
| 2 | `0x156d8` | `7f 0e 01 b9` | `str w31, [x19, #0x10c]` (по рецепту) |
| 3 | `0x15910` | `14 00 00 14` | безусловный переход |
| 4 | `0x1259d0` | `1f 81 0d b9` | — |
| 5 | `0xf0d04` | `81 00 80 52` | — |
| 6 | `0x138e7c` | `e2 03 08 aa` | — |
| 7 | `0x17d10` | `0d 00 00 14` | — |
| 8 | `0x24d44` | `03 00 80 52` | — |

Важно: в исходниках для LDY заданы **только замены** и исходный якорь первого
места. Исходные байты остальных семи мест отдельно не записаны — их целостность
проверяется через SHA-256 всего стокового файла.

Закреплённые константы:

- сток: размер `7 976 720` байт, SHA-256
  `4a2758f3da93142b08059f140c02fd8c4540ff98890081d3e4475f28c9f28f67`;
- результат: размер `7 976 800` байт, SHA-256
  `a2d1c3a7f0afcc87c19fff5daceed5e92b3f15b9a3306f088045f211c654dfc6`;
- первый якорь: `0x156a4`, `b8 ff ff 97`.

`identify()` для LDY:

- считает `Original(Magicos10Ldy)` при точном размере `LDY_STOCK_SIZE` и наличии
  якоря — **без проверки SHA**;
- считает `Patched(Magicos10Ldy)` только при точных размере и SHA patched;
- окончательную проверку SHA стока и результата делает `patch_ldy()`.

Поэтому `unlock-plan` может показать `proceed: true` для файла-ложного
срабатывания, а `unlock` затем остановится на проверке SHA ещё до записи.

### 1.5. NLA-LX2P: cert2 override, фикс seclib и риск записи LK

Устройство: `NLA-LX2P` / `HNNLA-M`, `MagicOS_9.0.0.294(C185E7R103P1)`,
Android 15, `ro.board.platform=mt6768`, `ro.soc.model=MT6769V/CB`. В репозитории
лежат дампы `docs/lk_a.bin` и `docs/lk_b.bin` (16 МиБ, SHA-256
`18abb3d214d95aa144d330b9f85c4c74c9356ca8494366df089d66b12cd9b1d8`, слоты
идентичны) и `docs/preloader_a.bin` (4 МиБ, SHA-256
`4ce74561fbfcc80f0300e6762d41a2709cf2ae4c40e3bd76e9543099711b1431`). В LK
сигнатура `SIG_10_JDY` найдена по `0x4c870`, место патча — `0x4c874`.

После патча `unlock::execute()` вызывает `re_sign_cert2()`: перед настоящим
DER `cert2` добавляется блок контекста `[0]` (`0xA0`) с новыми OID и хешами
(`2.16.886.2454.2.4` для заголовка и `2.16.886.2454.2.1` для образа). Это
**hash override**, а не настоящая переподпись. Он сработает, только если
preloader извлекает хеши из начала `cert2`, включая вставленный блок.

Что известно из публичных источников (без реверса этого preloader):

- **CVE-2023-20696 / GHSA-hwpx-69hh-6g59** — type confusion в ASN.1-парсере
  preloader. Первый фикс MediaTek не отключал извлечение хешей из подставленных
  OID, поэтому появились варианты override: блок `0xA0`, «сырой» OID + BIT
  STRING и обёртка BIT STRING.
  [Advisory](https://github.com/metaredteam/external-disclosures/security/advisories/GHSA-hwpx-69hh-6g59),
  [разбор sakrain](https://www.cnblogs.com/sakrain/p/21578248).
- В разборе sakrain (2026-07-17) описан более новый фикс seclib: после проверки
  подписи указатель на `cert2` переводится на **начало проверенного тела
  сертификата**, и только потом извлекаются хеши. Тело с подписью остаётся
  настоящим, а все блоки перед ним (`0xA0`, OID и т. п.) игнорируются. Автор
  пишет, что CVE «возможно, CVE-2025-20730».
- Официальное описание [CVE-2025-20730](https://www.cve.org/CVERecord?id=CVE-2025-20730)
  / [MediaTek November 2025](https://corp.mediatek.com/product-security-bulletin/November-2025)
  (`ALPS10068463`, `MSV-4141`) говорит лишь про «insecure default value» и
  «improper authentication». Привязка именно к pointer-reset фиксу —
  неофициальная, официального списка сборок с фиксом нет.
- Публичных подтверждений, какие даты сборки preloader содержат pointer-reset
  фикс, нет. Наоборот, публичный разбор `HEBEI77/earth-sbc-bypass` показывает,
  что preloader Redmi 12C MT6768 со сборкой `20260331-125445` всё ещё берёт хеш
  из первого совпавшего OID в начале `cert2`. А в разборе vivo MT6989W (прошивка
  конца 2026 года) `0xA0`-override всё ещё проходит.
- **Новый публичный обход для MT6768:**
  [`HEBEI77/earth-sbc-bypass`](https://github.com/HEBEI77/earth-sbc-bypass)
  (31.10.2026). Вместо `0xA0` перед `cert2` ставится 44-байтовый префикс
  `OID 2.16.886.2454.2.1 + BIT STRING`. Проверено на одном Redmi 12C
  (MT6768), не на Honor и не на NLA-LX2P. Это не обход pointer-reset фикса:
  сборка автора всё ещё сканирует `cert2` с начала. Автор прямо пишет, что для
  записи нужен BROM/DA и что другие прошивки не проверялись.
- Готового публичного эксплойта именно против seclib с pointer-reset фиксом не
  найдено. DA-эксплойты `heapb8`/`penumbra` для MT6768 и MagicOS 9 не
  подтверждены и к проверке `cert2` в preloader напрямую не относятся.

Строка сборки в дампе preloader — `2024_12_10` (`alps-mp-v0.mp1--2024_12_10_17_00`),
то есть **до** ноября 2025. Это довод за то, что старый парсер и `cert2`
override пройдёт. Но это не доказательство: Honor мог получить бэкпорт, а
точную версию seclib без реверса или проверки на устройстве мы не подтвердили.
Публичный обход `earth-sbc-bypass` теоретически можно попробовать, если override
не пройдёт, но на NLA-LX2P он не проверялся.

**Вывод о безопасности записи LK.** Патч LK меняет 4 байта и пересобирает
`cert2`; если preloader не примет новый `cert2`, телефон не загрузится.
Автоматического восстановления в инструменте нет. Запись можно считать
условно безопасной **только** при заранее проверенном пути восстановления
(рабочий BROM/DA или сервисное восстановление с оригинальным LK); без него
риск кирпича остаётся, и гарантии, что LK загрузится, нет. Перед записью
сохраните оба слота и проверьте, что восстановление реально доступно.

---

## 2. Быстрый старт и все пользовательские сценарии

### 2.1. Что нужно на Linux

- Один телефон Honor MediaTek с включённой отладкой по USB и подтверждённым
  запросом «Allow USB debugging».
- `adb` из Android SDK Platform-Tools: системный `android-tools` или загруженный
  командой `fetch-adb` / кнопкой **Get adb**.
- `DFRoot.apk` из `vendor/DFRoot.apk` или путь в `HONOR_DFROOT_APK`.
- Для сборки ядра — Rust (rustup, stable). Для GUI — Flutter stable и пакеты
  Linux desktop: `clang cmake ninja-build pkg-config libgtk-3-dev`.
- Свободное место под резервные копии и понимание риска: неудачная запись LK может
  превратить телефон в кирпич.

Официальные инструкции: [Rust](https://rust-lang.org/tools/install),
[Flutter Linux](https://docs.flutter.dev/platform-integration/linux/setup),
[adb](https://developer.android.com/tools/adb),
[Platform-Tools](https://developer.android.com/tools/releases/platform-tools).

### 2.2. GUI: полный проход

Запуск из исходников:

```bash
cd core
cargo build --release

cd ../ui
flutter pub get
flutter build linux --release
export HONOR_MTK_UNLOCKER_BIN="$PWD/../core/target/release/honor_mtk_unlocker"
flutter run -d linux
```

Что происходит по шагам (`ui/lib/src/wizard/wizard_screen.dart`):

1. Заставка, затем проверка выходной папки
   `~/honor-mtk-unlocker-output` (через `ensure_outdir`).
2. `check`: подключение ровно одного устройства в состоянии `device`.
3. Если модель не поддерживается и это не MediaTek — отказ без попытки root.
4. Если это неподдерживаемый MediaTek — предложение создать support pack.
5. Если `ro.boot.flash.locked == "0"` — **ранний останов**:
   «Bootloader already unlocked». Root не запускается, разделы не читаются.
6. Предложение начать временный root. При необходимости — установка DFRoot,
   ожидание нажатия «Launch root» (до трёх попыток по 120 секунд).
7. Чтение `lk_a` и `lk_b` (до 16 МиБ каждый) и разбор заголовков.
8. `unlock_plan`: если прошивка неизвестна — отказ и предложение support pack.
9. Подтверждение записи с задержкой 5 секунд.
10. `unlock_execute`: резервные копии, патч, re-sign cert2, запись, readback.
11. Экран «Reboot your device for unlock to take place». Сам инструмент телефон
    **не перезагружает**.

### 2.3. CLI: все команды

В установленном пакете бинарник называется `honor_mtk_unlocker`. Из исходников:

```bash
CLI="$PWD/core/target/release/honor_mtk_unlocker"
APK="$PWD/vendor/DFRoot.apk"
OUT="$HOME/honor-mtk-output"
```

| Команда | Что делает | Root | Пишет на телефон |
|---|---|---|---|
| `check` | Один телефон, свойства, модель, `flash.locked`. Возвращает ошибку для неподдерживаемой модели. | Нет | Нет |
| `fetch-adb` | Скачивает официальный `platform-tools` и кладёт `adb` рядом с бинарником или в пользовательский каталог. | Нет | Нет |
| `root <APK>` | Поднимает DFRoot и проверяет `uid=0(root)`. APK — **позиционный** аргумент. | Да | Ставит/запускает APK, меняет `persist.log.tag` |
| `partitions --apk <APK>` | Список блочных разделов через root-канал. | Да | Нет |
| `read-partition --name lk_a --out DIR [--mb N] --apk <APK>` | Читает раздел, сохраняет `DIR/lk_a.bin`, печатает SHA-256 и identity для `lk*`. | Да | Нет |
| `read-partition --path /dev/block/... --out DIR [--mb N] --apk <APK>` | То же по явному пути; имя файла берётся из последнего компонента пути. | Да | Нет |
| `unlock-plan --out DIR --apk <APK>` | Read-only анализ обоих LK-слотов, печатает JSON-план. | Да | Нет |
| `unlock --out DIR --danger-do-it --apk <APK>` | Резервные копии, патч, cert2, запись обоих слотов, readback. Без `--danger-do-it` откажется. | Да | **Да, LK** |
| `parse-lk FILE` | Разбор заголовка MTK blob, identity, SHA-256. Работает офлайн. | Нет | Нет |
| `patch-lk FILE [--variant auto\|71\|9\|ldy\|jdy] [--out FILE.patched]` | Офлайн-патч LK. Для single-site **без re-sign cert2**. | Нет | Нет |
| `support-pack --out DIR --apk <APK>` | Пытается получить root, снимает `lk_a.bin`, `lk_b.bin`, `manifest.json`, `PR_TEMPLATE.md`. | Пытается | Нет записи разделов; см. побочные эффекты DFRoot |
| `serve --out DIR` | JSON-lines сервер для Flutter. Вручную обычно не нужен. | По командам | По командам |

Примеры:

```bash
mkdir -p "$OUT"
"$CLI" fetch-adb
"$CLI" check
"$CLI" root "$APK"
"$CLI" partitions --apk "$APK"
"$CLI" read-partition --name lk_a --out "$OUT" --mb 16 --apk "$APK"
"$CLI" read-partition --name lk_b --out "$OUT" --mb 16 --apk "$APK"
"$CLI" unlock-plan --out "$OUT" --apk "$APK" > "$OUT/plan.json"
"$CLI" unlock --out "$OUT" --danger-do-it --apk "$APK" > "$OUT/unlock-report.json"
"$CLI" support-pack --out "$OUT" --apk "$APK"
"$CLI" parse-lk "$OUT/lk_a.bin"
"$CLI" patch-lk "$OUT/lk_a.bin" --variant auto --out "$OUT/lk_a.patched.bin"
```

Коды выхода: `0` — успех, `1` — ошибка выполнения, `2` — нет аргументов или
неизвестная команда. `unlock-plan` и `unlock` печатают ход выполнения в stderr, а
JSON-результат — в stdout. `support-pack` печатает метаданные и текст PR-шаблона.

**Важно для headless-режима:** `check` не завершает работу ошибкой при
`ro.boot.flash.locked=0`, а `unlock-plan` и `unlock` не проверяют это свойство.
Перед CLI-разблокировкой вручную проверьте:

```bash
adb shell getprop ro.boot.flash.locked   # "0" => уже разблокирован, unlock не запускать
```

### 2.4. Переменные окружения

| Переменная | Где используется | Назначение |
|---|---|---|
| `ADB` | `adb.rs` | Путь к бинарнику adb. Приоритет выше поиска рядом с executable и в `PATH`. |
| `HONOR_DFROOT_APK` | CLI, GUI | Путь к DFRoot.apk по умолчанию. |
| `HONOR_MTK_UNLOCKER_BIN` | Flutter | Путь к Rust sidecar. |
| `HONOR_BYNAME_DIR` | `partition.rs` | Подмена `/dev/block/by-name` (тесты/исследование). |
| `HONOR_CMD_FILE`, `HONOR_OUT_FILE` | `device.rs` | Подмена файлов root-канала (тесты). |
| `XDG_DATA_HOME`, `HOME`, `LOCALAPPDATA`, `USERPROFILE` | `adb.rs`, GUI | Куда скачивать adb и куда писать вывод по умолчанию. |

### 2.5. Сборка пакета CachyOS / Arch

```bash
git clone https://github.com/Redminote11tech/honor-mtk-unlocker.git honor-tool
cd honor-tool/packaging/cachyos
./make-src.sh
makepkg -si
```

Каталог клонирования **обязан называться `honor-tool`** при текущем `PKGBUILD`:
он делает `cd "$srcdir/honor-tool"`. `make-src.sh` архивирует каталог с именем
`basename` родительской папки. Если клонировать как `honor-mtk-unlocker` или
запустить сборку в CI-контейнере, где репозиторий смонтирован в `/src`, верхний
каталог архива будет другим и сборка упадёт. Это известный дефект упаковки, а не
ошибка вашей команды.

Установка даёт `/usr/bin/honor_mtk_unlocker`, обёртку `/usr/bin/honor-mtk-unlocker`
с переменными `HONOR_MTK_UNLOCKER_BIN` и `HONOR_DFROOT_APK`, Flutter bundle в
`/opt/honor-mtk-unlocker/`, меню и иконки.

---

## 3. Архитектура и поток данных

```text
Flutter UI (Dart)
  WizardScreen
    -> HonorBackend: JSON-lines через stdin/stdout процесса
         honor_mtk_unlocker serve --out <dir>
           -> proto.rs: Server::handle()
                check, root_prepare, root_wait, unlock_plan, unlock_execute,
                dump_support, read_partition, ...
                     |
                     v
Rust core
  device.rs     свойства устройства, DFRoot root-канал
  partition.rs  поиск разделов, чтение/запись dd + base64, readback
  lk.rs         контейнер LK, identify, single-site patch, LDY patch
  cert.rs       разбор контейнера разделов, SHA-256, cert2 override
  unlock.rs     plan -> backup -> patch -> re-sign -> write -> verify
  adb.rs        запуск системного adb
                     |
                     v
  adb shell -> Android -> DFRoot uid=0 -> /data/local/tmp/{cmd,out}
                     |
                     v
  /dev/block/by-name/lk_a, lk_b (только чтение или запись LK)
```

### 3.1. Последовательность `unlock::execute()`

1. Читает оба слота (до `LK_MAX_MB = 16` МиБ каждый).
2. Строит план. Если хотя бы один слот `Unknown`, слот отсутствует или не найден
   `lk_a`/`lk_b` — ошибка, запись не начинается.
3. Для каждого слота по порядку `lk_a`, затем `lk_b`:
   - сохраняет оригинал в `<out>/<slot>-original.bin`;
   - если слот уже `Patched`, пропускает патч и запись;
   - иначе вызывает `lk::patch()`;
   - вызывает `lk::re_sign_cert2()`;
   - если образ стал короче исходного чтения, дополняет его нулями до длины
     исходного образа;
   - считает SHA-256 итогового буфера;
   - пишет блоками по 4 КиБ (`dd seek=... conv=notrunc`), чанками по 48 КиБ
     base64; после каждого чанка ждёт маркер `WROTE_<block>`;
   - делает `sync`;
   - читает записанное обратно и сравнивает SHA-256.
4. Возвращает отчёт: `plan`, `backups`, `writes`, `readback_ok: true`, `notes`.

Ограничения этой последовательности:

- резервная копия сохраняется в начале итерации каждого слота — до проверки
  «уже пропатчен» и до возможной записи, а не общая копия обоих слотов до
  первой записи;
- если запись или readback первого слота не удалась, второй слот ещё не тронут;
- если первый слот записан успешно, а второй упал, телефон может остаться в
  половинчатом состоянии;
- автоматического восстановления из резервной копии нет;
- `readback_ok` в отчёте всегда `true`, потому что при несовпадении функция
  возвращает `Err`, а не отчёт с `false`.

### 3.2. Барьеры безопасности в коде

| Барьер | Где | Что проверяет |
|---|---|---|
| Один adb-девайс | `Adb::single_device()` | Ровно один `device`; отдельные ошибки для `unauthorized`, `offline`, отсутствия и нескольких устройств. |
| Модель | `collect_device_info()`, `is_honor90_lite()` | Префиксы/подстроки известных семейств. |
| MediaTek | `is_mtk_platform()` | `ro.board.platform` начинается с `mt` (без учёта регистра) **или** `ro.soc.model` содержит `MT`. |
| Ранний выход | `proto.rs::cmd_check` + GUI | `ro.boot.flash.locked == "0"` → `bootloader_unlocked = true`; GUI останавливается до root. |
| Неизвестный LK | `lk::identify()`, `patch()`, `patch_auto()` | Нет сигнатуры или байты не совпали с `expected_before` → отказ. |
| Неизвестный LDY | `patch_ldy()` | Точный размер, SHA-256 стока, якорь, SHA-256 результата. |
| План | `unlock::build_plan()` | Оба слота известны и присутствуют; иначе `proceed: false`. |
| Подтверждение CLI | `cmd_unlock()` | Без `--danger-do-it` запись запрещена. |
| Readback | `partition::verify_readback()` | Сравнение SHA-256 прочитанного образа с записанным. |

### 3.3. Форматы, которые нужно понимать

**MTK blob / LK (single-site).** `parse_header()` ожидает:

```text
0x000  u32 LE  0x58881688       магия
0x004  u32 LE  длина blob
0x008  8 байт  "lk\0..."
0x030  u32 LE  0x58891689       магия header2
0x200          начало кода; для фикстур 7.1/9 загрузочный адрес 0x48200000
```

Смещения в рецептах — **файловые**.payload offset = file offset − `0x200`.
`parse_header()` не проверяет каждое поле идеально: длина blob только
ограничивается сверху, id сравнивается без учёта регистра, а `0x200`
фиксирован. Для новых форматов контейнера этого может быть недостаточно.

**Контейнер разделов и cert2 (`cert.rs`).** LK — последовательность заголовков по
512 байт с магией `0x58881688`; extended-заголовок имеет магию `0x58891689` в
`+0x30`, размер данных `((dsize_extend << 32) | dsize)`, размер заголовка
`hdr_size`, выравнивание `alignment`. `cert*` привязываются к предыдущему
обычному разделу. `compute_hashes()` считает:

- `header_hash = SHA-256(512 байт сырого заголовка)`;
- `image_hash = SHA-256(data + нули до кратности 16)`;

`cert2_override()` строит DER-блок контекста `[0]` с OID и BIT STRING новых
хешей, затем дописывает исходный cert2. В `cert.rs` это проверено golden-тестом
против `oracle_override.bin` (1098 байт) и `oracle_patched.bin`.

**Root-канал.** `RootSession::exec()` кладёт base64 команды в `/data/local/tmp/cmd`,
ждёт появления `/data/local/tmp/out`, ищет в нём случайный sentinel
`__HONOR_EOF_<...>__` и возвращает текст до него. Команда разбивается на
несколько строк и завершается `echo <sentinel>`. Это защищает от чтения
недописанного файла, но таймаут — 60 секунд на команду.

**JSON-lines (`proto.rs`).**

```json
{"id":1,"cmd":"check","args":{}}
{"id":1,"ok":true,"result":{...}}
{"event":"progress","stage":"write-lk_a","message":"..."}
```

Flutter ждёт ответ с тем же `id` до 10 минут. События `progress` обновляют
подпись текущего этапа.

---

## 4. Разбор каждого файла

### 4.1. Корень репозитория, документация, CI

| Файл | Роль и что важно знать |
|---|---|
| `README.md` | Краткое описание, поддерживаемые модели, схема работы, быстрый старт, таблица патчей, FAQ, безопасность. Часть формулировок оптимистичнее кода: см. раздел 5. |
| `CONTRIBUTING.md` | Правила PR: маленькие изменения, golden-тест на каждое изменение формата LK, read-only путь для новых устройств. Упрощает добавление до одного `all_recipes`, хотя LDY показывает, что multi-site туда не входит. |
| `NOTES_SECWORLD.md` | Исторические заметки исследователя (2026-11-07 и позже): efuse/OTP, TEE, seccfg V4, LK MagicOS 9, TXWIN. Полезны для понимания, почему выбран патч LK. **Адреса TXWIN в начале заметок устарели**; см. раздел 5. |
| `LICENSE` | Полный текст GNU GPL v3. README указывает GPL-3.0-or-later. При этом `core/Cargo.toml` и `PKGBUILD` заявляют MIT — метаданные нужно согласовать до распространения. |
| `.gitignore` | Игнорирует `core/target`, `ui/build`, `.dart_tool`, платформы кроме Linux, каталоги пакета, выходные папки, `*.log`, `pl-dump/`, `efuse-dump/`, `tee-dump/`. Исследовательские дампы в репозиторий не попадают. |
| `.github/workflows/build.yml` | CI: `core` (cargo test + release), `ui` (flutter analyze + Linux release), `windows` (сборка runner, статический CRT, бандл `honor_mtk_core.exe`, DFRoot, adb), `package` (Arch-контейнер: `make-src.sh && makepkg`). У job `package` есть проблема с именем верхнего каталога архива (раздел 5). |

### 4.2. Rust-ядро (`core/`)

| Файл | Роль и детали |
|---|---|
| `core/Cargo.toml` | Пакет `honor_core` 0.1.0, edition 2021, лицензия в манифесте MIT. Зависимости: `base64`, `hex`, `serde` (derive), `serde_json`, `sha2`, `ureq`, `zip` (deflate). Один бинарник `honor_mtk_unlocker`. |
| `core/Cargo.lock` | Зафиксированные транзитивные версии. Менять только через `cargo` при необходимости; гайд не требует обновления зависимостей. |
| `core/src/lib.rs` | Публичные модули и декларация модели безопасности: парсинг/патч — чистые функции, устройство — за тонким слоем adb; запись только по явному пути, неизвестное не патчится. |
| `core/src/model.rs` | Общие типы: `PartitionInfo`, `PartitionKind`, `LkHeader`, `FpVariant` (4 варианта), `LkIdentity` (`Original`, `Patched`, `Unknown`), `PatchRecipe`, `DeviceInfo`, `hex_str()`. `DeviceInfo.supported` — только проверка модели; `is_mtk` отдельно. |
| `core/src/device.rs` | `is_honor90_lite()` (включая `NLA-LX2P`/`HNNLA-M`), `is_mtk_platform()`, `collect_device_info()`, DFRoot: `prepare_dfroot()`, `wait_for_root()`, `RootSession::exec()`, `auto_tap_launch_root()`. `prepare_dfroot()` ставит `persist.log.tag=V`, проверяет, что значение не начинается с `S`, ставит APK при отсутствии, запускает launcher, пытается нажать кнопку через `uiautomator`, удаляет старые `cmd`/`out`. `wait_for_root()` шлёт `id; echo <probe>` и проверяет `uid=0(root)`. `collect_device_info()` не выставляет `bootloader_unlocked` и `root_present` — это делает `proto.rs`/GUI. |
| `core/src/adb.rs` | Поиск adb: `ADB` → рядом с текущим executable → пользовательский каталог → `PATH`. `fetch_platform_tools()` скачивает `platform-tools-latest-{windows,darwin,linux}.zip` с `dl.google.com`, извлекает `adb` (+ две DLL на Windows), ставит `0755` на Unix. `single_device()` разбирает `adb devices`. `shell`, `getprop`, `setprop`, `is_package_installed`, `install_apk`, `resolve_launcher`, `start_launcher`. На Windows запускает `adb start-server` с null stdio до команд, чтобы демон не наследовал pipe. |
| `core/src/partition.rs` | `discover()` читает `/dev/block/by-name/*` через `readlink -f`, иначе ищет `lk*`, `boot*`, `recovery*` в `/dev/block`. `resolve_by_name()`, `resolve_preloader()`. Чтение: `dd bs=4096 skip=<блоки> count=<блоки> | base64`, чанк 48 КиБ, вывод декодируется и склеивается. `partition_size()` пробует `blockdev --getsize64`, `stat -c%s`, `wc -c`; при неудаче читает до лимита. Запись: base64 → `dd of=<path> bs=4096 seek=<блок> conv=notrunc`, проверка маркера. `verify_readback()` сравнивает SHA-256. |
| `core/src/lk.rs` | Главный файл портирования. Константы магии и payload `0x200`; сигнатуры `SIG_71`, `SIG_9`, `SIG_10_JDY` (JDY `0x4cd90` и NLA-LX2P `0x4c874`) и их patched-варианты; LDY-константы; `recipe()`; `all_recipes()` (3 single-site); `parse_header()`; `find_site()`; `identify()`; `hint_fingerprint()` (ищет `c4 f8 04 51`, но **нигде не вызывается** из CLI/UI); `patch()`; `patch_auto()`; `patch_ldy()`; `re_sign_cert2()`; unit-тесты. `patch_auto()` не вызывает re-sign. `re_sign_cert2()` оставляет образ без изменений, если cert2 уже сходится или его нет. |
| `core/src/cert.rs` | `Header`, `Partition`, `Image`: разбор заголовков и cert-разделов, `compute_hashes()`, `matches_cert2()`, `rebuild()` с установкой `image_list_end=1` только у последнего элемента. DER-помощники, `override_hashes()`, `build_hash_override_block()`, `set_cert2_data()`, `cert2_matches()`, `cert2_override()`. Исходно порт логики `liblk` и `lk-unlock` (указаны в комментариях). Unit-тесты: разбор LK9, сравнение override с oracle, сравнение полного rebuild с oracle после «переворота» образа. |
| `core/src/unlock.rs` | Оркестратор. `lk_plan()`, `build_plan()`, `plan()`, `save()`, `execute()`. `plan()` читает слоты и ничего не пишет. `execute()` дополнительно перечитывает слоты, делает backup, патч, re-sign, padding, запись, readback. Для LDY `lk_plan()` берёт `recipe(v)`-заглушку, поэтому в плане site будет `0x0`. |
| `core/src/proto.rs` | JSON-lines сервер для Flutter и общая функция `make_support_pack()`. Команды: `ping`, `check`, `root`, `root_prepare`, `root_wait`, `root_status`, `ensure_outdir`, `fetch_adb`, `partitions`, `read_partition`, `dump_support`, `unlock_plan`, `unlock_execute`. `cmd_check` заполняет `bootloader_unlocked = (flash_locked.trim() == "0")` и `root_present` через `session.is_root()`. `make_support_pack()` проверяет только `is_mtk`; создаёт каталог `support-pack-<serial>`, читает LK при наличии сессии, пишет manifest и PR-шаблон. |
| `core/src/bin/honor_mtk_unlocker.rs` | CLI и sidecar. Разбирает только позиционную команду и пары `--key value`; `opt()` возвращает значение после ключа. `outdir()` по умолчанию `honor-tool-output` в текущем каталоге. `rooted()` берёт APK из `--apk`, затем `HONOR_DFROOT_APK`, затем `vendor/DFRoot.apk` относительно CWD, и всегда поднимает **новую** root-сессию. `cmd_check` проверяет только `info.supported`, но не `info.is_mtk`. `cmd_support_pack` вызывает `rooted()` до проверки MediaTek внутри `make_support_pack()`. |

### 4.3. Тесты и фикстуры (`core/tests/`)

| Файл | Роль и детали |
|---|---|
| `core/tests/e2e_fake_dev.rs` | End-to-end на фейковом adb: `check` → `root` → `partitions` → `read-partition` → `unlock-plan` → `unlock` → `support-pack`. Копирует `lk_71_a_original.bin` в оба слота, проверяет `ROOT OK`, `Original(Magicos71)`, `proceed: true`, `readback_ok: true`, побайтовое совпадение обоих слотов с `re_sign_cert2(patched)+padding`, наличие backup-файлов и support-pack. Покрывает только `Magicos71`; UI не тестирует. |
| `core/tests/fixtures/fake_adb.sh` | Bash-эмулятор adb. Отдаёт пропсы (`CRT-NX1`, `mt6833`, `MT6833`, `flash.locked=1` и др.), установку/launcher, а запись в root-канал декодирует и **выполняет через `eval`** в `FAKE_SANDBOX`. Переменные: `FAKE_MODEL`, `FAKE_SERIAL`, `FAKE_PLATFORM`, `FAKE_SOC_MODEL`, `FAKE_FLASH_LOCKED`. Это тестовая песочница, не граница безопасности. |
| `core/tests/fixtures/README.md` | Происхождение и SHA-256 основных фикстур, команды пересоздания из исследовательского каталога. Упоминает `seccfg`-файлы, хотя текущие тесты их не читают. |
| `lk_71_a_original.bin` | Сток MagicOS 7.1, 4 194 304 байта, SHA-256 `552a1623c30146c493edd793e00117d05df7a707f181f30f2b08c6dd1462ff2d`. Используется в unit- и e2e-тестах. |
| `lk_71_a_patched.bin` | Золотой результат ручного/независимого патча (только 4 байта в `0x403c4`), 4 194 304 байта, SHA-256 `b40207b4d7a0ca1ce0c553cb9e8bf747020007ea303497308ec3ead1f5b24d2d`. **Без re-sign cert2.** |
| `lk_9_a_original.bin` | Сток MagicOS 9, 4 194 304 байта, SHA-256 `91476bfab95be519c183703d4cbaa1a09dd147dc579177c05668653be3554368`. Используется в тестах LK и cert. |
| `lk_9_a_patched.bin` | Золотой результат для `0x4acc0` (4 байта), 4 194 304 байта, SHA-256 `ec2867329c58f1d8dade8d3eb89c9a86688e27d0e2b4a1e75a95b53b6c1f0ef5`. Без re-sign. |
| `oracle_cert2.bin` | 1008 байт. В текущем коде не referenced. |
| `oracle_flip.bin` | 4 194 304 байта; вход для проверки полного цикла cert2 override/rebuild в `cert.rs`. |
| `oracle_hh.bin`, `oracle_ih.bin` | По 32 байта. В текущем коде не referenced. |
| `oracle_override.bin` | 1098 байт; эталон блока override от upstream. Сравнивается побайтово в `cert.rs`. |
| `oracle_patched.bin` | 2 636 800 байт; эталон пересобранного контейнера (без padding до размера раздела). Сравнивается побайтово. |
| `seccfg_locked.bin`, `seccfg_unlocked.bin` | 8 388 608 и 4096 байт, состояния `0x01` и `0x03`. В текущих тестах не используются; нужны только как исторические образцы. |

### 4.4. Flutter-интерфейс (`ui/`)

| Файл | Роль и детали |
|---|---|
| `ui/README.md` | Стандартная заготовка Flutter, полезной информации о проекте почти не содержит. |
| `ui/pubspec.yaml` | Имя `honor_mtk_unlocker`, версия 0.1.0, Dart SDK `>=3.3.0 <4.0.0`, зависимости `flutter` и `window_manager ^0.4.3`, dev — `flutter_test`. |
| `ui/pubspec.lock` | Зафиксированы версии, в том числе `window_manager 0.4.3`, `screen_retriever 0.2.2`, `window_manager` и SDK-ограничения Dart `>=3.11.0-0 <4.0.0`, Flutter `>=3.18.0-18.0.pre.54`. |
| `ui/analysis_options.yaml` | Исключает `build/**`, `linux/**`; правила `prefer_const_constructors`, `prefer_const_declarations`, `unnecessary_this`. |
| `ui/lib/main.dart` | `WidgetsFlutterBinding.ensureInitialized()`, окно 920×640, минимум 640×480, скрытая системная рамка (`TitleBarStyle.hidden`), `runApp(HonorToolApp())`. |
| `ui/lib/src/app.dart` | `MaterialApp` без debug-баннера, тема `buildTheme()`, домашний экран `WizardScreen`. |
| `ui/lib/src/theme.dart` | Material 3, seed `0xFF6C4DF6`, светлая схема, карточки без elevation со скруглением 20, кнопки высотой 48. |
| `ui/lib/src/services/honor_backend.dart` | Запуск sidecar, разрешение пути к нему, чтение stdout/stderr, JSON-lines запросы/ответы, таймаут 10 минут, события. Порядок поиска бинарника: `HONOR_MTK_UNLOCKER_BIN` → рядом с Flutter executable (`honor_mtk_core[.exe]`, затем `honor_mtk_unlocker[.exe]`, исключая самого себя) → `../core/target/release/honor_mtk_unlocker[.exe]` → имя из `PATH`. Типы `DeviceInfo`, `PartitionInfo`, `PartitionRead`, `UnlockPlan`. |
| `ui/lib/src/wizard/wizard_screen.dart` | Весь UI и сценарий: заставка 3,2 с, выбор DFRoot.apk, `_run`, `_checks`, `_runSupportPack`, `_supportDumpPhase`, `_rootPhase`, `_dumpPhase`, `_patchConfirmPhase`, `_writePhase`, `_fetchAdb`, кастомный title bar, карточки шагов, результата, support pack, диалоги с обратным отсчётом. Ключевые особенности: ранний выход по `bootloaderUnlocked == true`; при поддержке неподдерживаемого MTK предлагает pack; `_runSupportPack` не проверяет `isMtk`/`supported` до попытки root; `_supportDumpPhase` помечает шаг выполненным, даже если файлов LK нет; после записи показывает «Reboot», но не перезагружает телефон. |
| `ui/.metadata` | Служебные ревизии Flutter для миграции; не редактировать вручную. |
| `ui/.gitignore` | Стандартные исключения Flutter/Dart; дополняет корневой `.gitignore`. |
| `ui/linux/.gitignore` | Игнорирует `flutter/ephemeral`. |
| `ui/linux/CMakeLists.txt` | Проект `runner`, `BINARY_NAME=honor_mtk_unlocker`, `APPLICATION_ID=com.honor.mtkunlocker`, GTK3 через pkg-config, установка bundle в `build/linux/.../bundle`, rpath `$ORIGIN/lib`. |
| `ui/linux/flutter/CMakeLists.txt` | Сгенерированный Flutter-слой: подключает `ephemeral/generated_config.cmake`, GTK/GLIB/GIO, `libflutter_linux_gtk.so`, ICU, AOT `libapp.so`; помечен «should not be edited». |
| `ui/linux/flutter/generated_plugin_registrant.cc`, `ui/linux/flutter/generated_plugin_registrant.h`, `ui/linux/flutter/generated_plugins.cmake` | Сгенерированная регистрация плагинов `screen_retriever_linux` и `window_manager`. Руками не править. |
| `ui/linux/runner/CMakeLists.txt` | Собирает `main.cc`, `my_application.cc`, registrant; линкует flutter и GTK. |
| `ui/linux/runner/main.cc` | Точка входа GTK-приложения. |
| `ui/linux/runner/my_application.cc` | GTK-окно без header bar (кастомный title bar рисует Flutter), заголовок «Honor MTK Unlocker», размер по умолчанию 1280×720, `FlDartProject`, `FlView`, регистрация плагинов. |
| `ui/linux/runner/my_application.h` | Объявление `MyApplication` / `my_application_new()`. |

### 4.5. Упаковка (`packaging/cachyos/`)

| Файл | Роль и детали |
|---|---|
| `PKGBUILD` | Пакет `honor-mtk-unlocker 0.1.0-17`, `arch=x86_64`, `depends=(gtk3 libglvnd android-tools)`, `makedepends=(rust flutter cmake ninja clang pkgconf imagemagick)`. Собирает Rust и Flutter, раскладывает CLI, bundle, обёртку, APK, `.desktop`, SVG и PNG-иконки. В метаданных `license=('MIT')`, что расходится с `LICENSE`. Ожидает исходники в `$srcdir/honor-tool`. |
| `README.md` | Короткая инструкция сборки и таблица установленных путей. Команда `cd honor-tool/packaging/cachyos` согласуется с PKGBUILD только при таком имени каталога. |
| `make-src.sh` | Архивирует родительский каталог репозитория в `honor-mtk-unlocker-src.tar.gz`, исключая `.git`, `target`, `build`, `.dart_tool`, архивы, plugin-файлы, `cachyos/src`, `cachyos/pkg`. Имя верхнего каталога = `basename "$ROOT"`. Строка `OUT=` дважды — безвредно. |
| `honor-mtk-unlocker.desktop` | Пункт меню `Exec=honor-mtk-unlocker`, `Terminal=false`, категории Utility/System, ключевые слова android/bootloader/unlock/honor/adb. |
| `honor-mtk-unlocker.install` | Удаляет устаревшие файлы старого пакета `honor-tool` перед установкой/обновлением. |
| `honor-mtk-unlocker.svg` | Иконка 256×256: фиолетовый градиент, телефон, замок. Используется `convert` из ImageMagick для PNG 64/128/256/512. |

### 4.6. Исследовательские материалы (`mtk-re-tools/`) и `vendor/`

| Файл | Роль и детали |
|---|---|
| `mtk-re-tools/TXWIN_HANDOFF.md` | Итоговый отчёт по проверке TXWIN для MT6833. Статус: статический анализ завершён, переполнение USB DMA присутствует, но рабочий forge не получен; все три кандидата URB ломали handshake, устройство само возвращалось в Android. Содержит исправленные адреса: DAA gate `0x24BBC8`/`0x24BC20`, слот `0x26DF30`, USB dev `0x279E9C`, URB `0x41c`, кандидаты `0x279DA8`, `0x27A1D8`, `0x27A718`. Это **не эксплойт и не часть unlock**. |
| `mtk-re-tools/TXWIN_PROBE.md` | Протокол проверки и таблица статических фактов. Часть формулировок о «неизвестном runtime RX URB» и некоторые адреса — ранняя версия; итог и исправленные значения — в `TXWIN_HANDOFF.md`. |
| `mtk-re-tools/txwin-discover.py` | Python + Capstone: ищет Thumb-2 функцию DAA gate по `cmp #0x11/#0x22` и цепочке литералов, печатает адрес функции, слота, глубину разыменований. Запуск: `python3 txwin-discover.py preloader_a.bin --gfh-off 0x1000 [--out target.json]`. Требует `pip install capstone`. `gen_target_json()` подставляет **захардкоженную старую USB-геометрию** (`0x279D9C`, `0x27A680`, `0x27A718`, `0x27ABFC`), поэтому JSON-вывод скрипта нельзя считать актуальной геометрией. В unlock-путь не входит. |
| `mtk-re-tools/mt6833_90lite_target.json` | Ручной target-файл с «исправленными» полями (`gate_fn 0x24BBC8`, `daa_state 0x26DF30`, `usb_dev 0x279E9C`, URB `0x279DA8/0x27A1D8/0x27A718`), но `vfy_addr` равен `gate_fn` (это не caller `0x9E70`), а `rx_urb`/`fake_urb`/`ep0_urb`/`in_urb` — `null`. Использовать только как черновик. |
| `mtk-re-tools/__pycache__/txwin-discover.cpython-314.pyc` | Скомпилированный байткод Python 3.14, случайно попавший в git. Для работы не нужен, переносимость нулевая; кандидат на удаление из репозитория. |
| `vendor/DFRoot.apk` | Сторонний APK DirtyFrag/DirtyFragRoot для временного root, 92 370 байт, SHA-256 `f03502e817625838e284235770af86a9aa38454bec23453381f5739eb979ab5f`. Авторство и лицензия не описаны в репозитории. Используется только как инструмент получения uid 0. |

### 4.7. С чего начинать чтение кода

1. `model.rs` → `lib.rs` — типы и границы.
2. `lk.rs` (`identify`, `patch`, `patch_ldy`, `re_sign_cert2`) и `cert.rs` —
   самое рискованное место.
3. `device.rs` + `adb.rs` + `partition.rs` — как чтение и запись попадают на
   телефон.
4. `unlock.rs` → `proto.rs` → CLI → `wizard_screen.dart` — оркестрация и UI.

---

## 5. Известные расхождения и ловушки

Это не пожелания, а обнаруженные по коду особенности. Пока они не исправлены,
гайд и проверки должны их учитывать.

1. **Ранний выход при уже разблокированном телефоне есть только в GUI.**
   `unlock-plan` и `unlock` не смотрят на `ro.boot.flash.locked`. Они сначала
   поднимают root, затем читают слоты. При `Original` CLI может записать патч,
   хотя телефон уже разблокирован. Для CLI проверяйте свойство вручную.

2. **Кнопка «Create support pack (PR)» и CLI `support-pack` проверяют MediaTek
   поздно.** GUI-кнопка вызывает `_supportDumpPhase()` → `_rootPhase()` без
   проверки `isMtk`; CLI `cmd_support_pack()` вызывает `rooted()` до
   `make_support_pack()`. Для неподдерживаемого MediaTek это нормально, но для
   Snapdragon инструмент сначала попытается поставить/запустить DFRoot, и только
   потом ядро откажет. В основном мастере (`Start`) проверка `!isMtk` происходит
   до root. Если нужен строгий отказ без побочных эффектов, используйте `Start`
   или сначала исправьте порядок проверок в коде.

3. **Support pack не привязан к Honor и к «неподдерживаемым».** Ядро проверяет
   только `is_mtk`. Пакет можно создать и для уже поддерживаемого Honor, и для
   MediaTek другого бренда. Для портирования Honor это не опасно, но не
   соответствует буквальному тексту README «every other Honor MediaTek device».

4. **Support pack может быть успешным без LK-дампов.** Если root не получен,
   `make_support_pack()` всё равно пишет `manifest.json` и `PR_TEMPLATE.md`, а
   `files` остаётся пустым (или содержит только один слот). `PR_TEMPLATE.md`
   при этом всё равно содержит строки «Attach lk_a.bin and lk_b.bin». Всегда
   проверяйте `files`, `failures`, `root_status` и наличие файлов.

5. **«Read-only support pack» не означает отсутствие изменений в Android.**
   Подготовка DFRoot делает `setprop persist.log.tag V`, при отсутствии ставит
   APK, запускает activity, удаляет `/data/local/tmp/cmd` и `/data/local/tmp/out`.
   Разделы телефона при этом не пишутся.

6. **`patch-lk` не равен финальному записываемому образу.** Для `Magicos71`,
   `Magicos9`, `Magicos10Jdy` команда меняет только 4 байта. `re_sign_cert2()`
   вызывается в `unlock::execute()` после `patch()`. Для LDY `patch_ldy()` сам
   делает cert2 override. Не прошивайте результат `patch-lk` для single-site как
   готовый LK и не используйте его как финальный golden: golden в тестах — это
   именно образ **до** re-sign.

7. **План LDY показывает `site_offset: 0x0`.** `lk_plan()` для `Original`
   берёт фактическое место из `lk::patch()` (`0x4c874` для NLA-LX2P), а для
   LDY оставляет заглушку `lk::recipe(v)` с нулями. Текст шага также общий
   («fb unlockstate + re-sign cert2»), а не про 8 мест. На безопасность записи
   это не влияет, но отчёт LDY вводит в заблуждение.

8. **`identify()` для LDY не проверяет SHA стока.** Ложный файл нужного размера
   с якорем получит `Original(Magicos10Ldy)` и `proceed: true`. `patch_ldy()`
   затем откажется по SHA до записи. Не считайте `proceed: true` доказательством
   валидности LDY-образа.

9. **Покрытие тестами неодинаково.** Для 7.1 и 9 есть реальные стоковые и
   patched-фикстуры и golden-сравнения. Для X6b и NLA-LX2P (`Magicos10Jdy`) тест
   строит синтетический минимальный контейнер: реальные дампы NLA-LX2P лежат в
   `docs/lk_a.bin`/`docs/lk_b.bin`, но как фикстуры тестов не подключены; для
   X6b реального JDY-дампа в репозитории нет.
   Для LDY есть только проверка констант и синтетическая идентификация по
   размеру/якорю; `patch_ldy()` на реальном 7,9-МиБ дампе не тестируется. Oracle
   cert2 относится к MagicOS 9. `seccfg_locked/unlocked`, `oracle_cert2`,
   `oracle_hh`, `oracle_ih` тестами не используются.

10. **Автоматического отката и команды restore нет.** Сообщение
    `readback mismatch after write, restore backups` — это лишь текст ошибки.
    Резервные копии лежат в выходной папке, но восстанавливать их придётся
    отдельными средствами.

11. **Документация TXWIN противоречит сама себе.** В `NOTES_SECWORLD.md` в
    разделе TXWIN указаны `0x24BAC8` / файл `0x4ABC8` и слот `0x26DE30`; в
    `TXWIN_PROBE.md` и `TXWIN_HANDOFF.md` — исправленные `0x24BBC8`/`0x24BC20`
    и `0x26DF30`; `txwin-discover.py` генерирует третью геометрию USB. Итоговым
    считайте только `TXWIN_HANDOFF.md`, и помните: рабочий forge не получен.

12. **Упаковка CachyOS зависит от имени каталога.** См. раздел 2.5. CI-job
    `package` монтирует репозиторий в `/src`, `make-src.sh` кладёт в архив
    верхний каталог `src/`, а `PKGBUILD` ищет `$srcdir/honor-tool`. Локальная
    инструкция работает только при клоне в каталог `honor-tool`.

13. **Лицензионные метаданные расходятся.** `LICENSE` и README — GPLv3
    (`GPL-3.0-or-later`), `core/Cargo.toml` и `PKGBUILD` — MIT. Для PR и
    публикации пакета это надо привести к одному виду.

14. **UI не перезагружает телефон.** Успех — это только запись и readback.
    `FB LockState` изменится после перезагрузки.

---

## 6. Полный разбор сценариев использования

| Сценарий | GUI (`Start`) | CLI / ядро | Последствия |
|---|---|---|---|
| Поддерживаемый Honor MTK, `flash.locked != 0` | Полный мастер | `unlock-plan` → `unlock --danger-do-it` | Backup, патч, re-sign, запись обоих слотов, readback, сообщение о перезагрузке. |
| Поддерживаемый, `ro.boot.flash.locked=0` | После `check` сразу «Bootloader already unlocked» | `check` покажет `flash.locked: 0`; `unlock` сам не остановится | В GUI: без root и без записи. В CLI: проверяйте вручную. |
| Неподдерживаемый Honor MTK | `Start` предлагает support pack | `support-pack` | Пытается root; pack с LK или без. |
| Не-MediaTek (Snapdragon и т. п.) | `Start` отказывает до root | `check`/`support-pack`: см. ловушку №2 | `Start`: без дампов и root. CLI: возможна попытка DFRoot до отказа ядра. |
| Оба слота уже `Patched`, телефон ещё показывает locked (до перезагрузки) | План `proceed: true`, запись пропускается, показывается экран перезагрузки | `unlock` вернёт `writes: []`, `readback_ok: true` | Backup-файлы создаются, запись не выполняется. После перезагрузки состояние должно обновиться. |
| Один слот `Patched`, другой `Original` | Патчится только `Original`, второй слот пропускается | То же | Backup делается для обоих слотов; `writes` содержит только изменённый слот. |
| Поддерживаемая модель, неизвестный LK | После дампа `unlock_plan` → `proceed: false`, предложение pack | `unlock-plan` печатает `proceed: false`; `unlock` вернёт ошибку | Записи нет. `lk_a.bin`/`lk_b.bin` уже лежат в выходной папке GUI. |
| Нет root / DFRoot не запущен | До трёх попыток по 120 с; при отказе мастер останавливается | `root`/`support-pack` ждут до 300 с | В support pack попадут только метаданные и шаблон. |
| Пользователь нажал Cancel до подтверждения записи | `_terminal = aborted` | Для `unlock` без `--danger-do-it` — ошибка до записи | Разделы не изменены; DFRoot и `persist.log.tag` могли остаться изменёнными. |
| Нет устройства, `unauthorized`, `offline`, несколько устройств | Диалог «Device not ready» с Retry/Cancel | Текстовая ошибка от `single_device()` | Ничего не пишется. |
| Нет adb | Ошибка запуска/`check`; кнопка **Get adb** | `fetch-adb` | Скачивается официальный `platform-tools`; на Linux нужен доступ к `dl.google.com`. |
| Ошибка записи/readback | Мастер показывает ошибку | `unlock` возвращает ошибку | Автоотката нет; backup изменявшегося слота уже сохранён. |
| Офлайн-исследование без телефона | — | `parse-lk`, `patch-lk`, `cargo test` | Телефон не нужен; `patch-lk` не переподписывает single-site. |
| Исследование preloader MT6833 | — | `txwin-discover.py` | Нужны дамп preloader и Capstone; результат не является эксплойтом. |

---

## 7. Пошаговое портирование нового устройства

### 7.1. Правила, которые нельзя нарушать

- Работайте только со своим устройством или устройством, на которое есть явное
  разрешение. Учитывайте закон, гарантию и риск необратимой поломки.
- Сначала read-only: `check`, support pack, `parse-lk`, `unlock-plan`. Только
  потом любая запись.
- Не добавляйте патч по догадке. Неизвестный LK должен оставаться неизвестным до
  появления проверенной сигнатуры/хеша и golden-теста.
- Не расширяйте патч на `seccfg`, `boot`, `oeminfo`, `preloader` и другие
  разделы в рамках этой задачи. Инструмент пишет только LK.
- Не обещайте постоянную разблокировку. Проверяйте `FB LockState` и помните, что
  `USER LockState` остаётся `LOCKED`.
- Не прошивайте LK через `fastboot flash` на заблокированном телефоне: ворота
  fastboot его отклонят. Рабочий путь проекта — временный root и запись блочного
  устройства из Android.
- Не используйте непроверенные BROM/DA-эксплойты как «запасной вариант» без
  отдельного исследования и понимания риска. TXWIN в этом репозитории не доведён
  до рабочего состояния.

### 7.2. Инструменты

| Инструмент | Зачем | Установка / ссылка |
|---|---|---|
| `honor_mtk_unlocker` | Support pack, план, патч, тесты | Собрать из `core/` |
| Официальный `adb` | Свойства, shell, DFRoot | `android-tools` в дистрибутиве или `fetch-adb`; [документация](https://developer.android.com/tools/adb) |
| DFRoot | Временный uid 0 для чтения LK | `vendor/DFRoot.apk`; сторонний проект |
| Python 3 | SHA-256, разбор контейнеров, скрипты | `python3` |
| `sha256sum`, `xxd`, `cmp`, `stat` | Быстрые проверки файлов | `coreutils`, `vim-common` / аналог |
| Capstone Python | Дизассемблирование Thumb-2/AArch64 в скриптах | `python3 -m pip install capstone`; [Python bindings](https://github.com/capstone-engine/capstone/blob/next/bindings/python/README.md) |
| Ghidra | Интерактивный дизассемблер/декомпилятор | [Releases](https://github.com/NationalSecurityAgency/ghidra/releases). На 20.12.2026 актуальный релиз на странице — 12.2; ему нужен JDK 25. |
| ARM-capable `objdump` / `llvm-objdump` | Быстрый взгляд на инструкции без Ghidra | Пакет binutils/LLVM с поддержкой ARM; системный x86 `objdump` не подойдёт |
| `liblk` / `lk-unlock` / upstream LDY | Независимый oracle для cert2 и multi-site | Проекты, указанные в комментариях `cert.rs` и `lk.rs`; используйте закреплённые версии/коммиты |

`txwin-discover.py` — только исследовательский анализатор preloader, не
универсальный дизассемблер и не часть процесса портирования LK.

### 7.3. Шаг 1. Собрать данные об устройстве и support pack

Сначала проверьте связь и свойства:

```bash
adb devices
adb shell getprop ro.product.model
adb shell getprop ro.product.device
adb shell getprop ro.board.platform
adb shell getprop ro.soc.model
adb shell getprop ro.build.version.sdk
adb shell getprop ro.build.display.id
adb shell getprop ro.build.version.incremental
adb shell getprop ro.boot.slot_suffix
adb shell getprop ro.boot.flash.locked
adb shell getprop ro.kernel.version
adb shell uname -r
```

`ro.kernel.version` — именно то свойство, которое пишет support pack. На части
устройств оно может быть пустым; `uname -r` даст версию ядра дополнительно.

Затем создайте пакет через мастер: `Start` на неподдерживаемом Honor MTK
предложит support pack. Либо вручную:

```bash
CLI="$PWD/core/target/release/honor_mtk_unlocker"
APK="$PWD/vendor/DFRoot.apk"
OUT="$HOME/honor-mtk-output"
mkdir -p "$OUT"
"$CLI" support-pack --out "$OUT" --apk "$APK"
```

На телефоне подтвердите отладку и нажмите «Launch root» в DFRoot. После
завершения проверьте пакет:

```bash
PACK="$OUT/support-pack-<serial>"
ls -la "$PACK"
python3 -m json.tool "$PACK/manifest.json"
sha256sum "$PACK/lk_a.bin" "$PACK/lk_b.bin"
```

Признаки полноценного пакета:

- `root_status` — `rooted` (но смотрите и на `files`);
- в `files` ровно две записи `lk_a` и `lk_b`;
- `size` и `sha256` в manifest совпадают с `stat` и `sha256sum`;
- `failures` пуст, `notes` не содержит сообщений о неудачном root;
- `PR_TEMPLATE.md` содержит корректные модель, сборку, SoC, слоты и хеши.

Если `lk_a.bin` или `lk_b.bin` отсутствуют, пакет **неполный**. Причина обычно в
том, что DFRoot не дал uid 0, раздел не найден или чтение упало. Не отправляйте
такой пакет как «дампы LK»: приложите manifest с ошибкой и добейтесь root.

Что прикладывать в PR: `lk_a.bin`, `lk_b.bin`, `manifest.json`,
`PR_TEMPLATE.md` или его текст. **Не** прикладывайте `seccfg`, `oeminfo`,
`boot`, `efuse`, `tee` и другие разделы. В manifest есть серийный номер и
локальные пути — проверьте, что вам комфортно их публиковать.

### 7.4. Шаг 2. Проверить дампы и определить семейство

```bash
"$CLI" parse-lk "$PACK/lk_a.bin"
"$CLI" parse-lk "$PACK/lk_b.bin"
sha256sum "$PACK/lk_a.bin" "$PACK/lk_b.bin"
cmp -s "$PACK/lk_a.bin" "$PACK/lk_b.bin"; echo "slots_equal=$?"
```

Для нового устройства ожидаемо `identity: Unknown`. Это не ошибка, а исходная
точка. Проверьте:

- магию в начале (`xxd -l 0x60`): `88168858` (little-endian `0x58881688`),
  `id` содержит `lk`, в `+0x30` — `89168958` (`0x58891689`) для знакомого
  формата;
- размеры слотов. Если `lk_a` и `lk_b` — разные сборки (например, после OTA
  обновился только один слот), понадобятся рецепты для обеих;
- `parse_header()` может не подойти для нестандартного контейнера. Тогда
  сначала нужен отдельный разбор формата, а не подгонка `PAYLOAD_OFFSET`.

Для 32-битных образцов, где payload начинается с `0x200`:

```bash
tail -c +513 "$PACK/lk_a.bin" > "$OUT/lk_a.payload.bin"
```

Это только копия кода для анализа; патчить и записывать нужно исходный контейнер.

### 7.5. Шаг 3. Статический анализ

#### Ghidra

1. Установите JDK 25 и распакуйте официальный релиз Ghidra, запустите
   `./ghidraRun`.
2. Создайте проект и импортируйте `$PACK/lk_a.bin` как **Raw Binary**.
3. Для Thumb-2 выберите ARM little-endian (32-bit) и режим Thumb. Для первого
   ориентира возьмите MagicOS 9 фикстуру из репозитория: `lk_9_a_original.bin`.
4. Для образцов 7.1/9 из этого репозитория документирована привязка:
   `VA = file_offset + 0x481ffe00`, то есть payload с файлового `0x200`
   попадает в `0x48200000`. В Ghidra задайте base `0x481ffe00`.
5. Проверьте известные места, чтобы убедиться в правильности базы и Thumb:
   - MagicOS 9: файл `0x4acc0` → VA `0x4824aac0`; рядом должны быть
     `MOV R5, R0` / `CBZ R0` и запись `STR R5, [R4, #4]`;
   - MagicOS 7.1: файл `0x403c4` → VA `0x482401c4`; `BL` перед контекстом
     `STR R5, [R4, #4]`.
6. Для **нового** устройства базу нельзя слепо копировать с 7.1/9. Сначала
   определите, где загружается payload (по загрузчику, таблице разделов,
   соседним образам или сравнением с известным дампом). Если базы нет — можно
   работать в Ghidra с base `0` и пересчитывать адреса от offset, но не
   записывайте в рецепт VA вместо файлового offset.
7. Ищите не только «похожую инструкцию», а функцию обработки fastboot/LK,
   которая читает или кэширует состояние разблокировки и сохраняет его в поле
   `+0x104` (для single-site семейства). Полезные ориентиры: строки и вызовы,
   связанные с `fastboot`, `lock_state`, `unlock`, `seccfg`, `oem unlock`;
   перекрёстные ссылки на инструкцию `STR ..., [Rn, #4]` с сигнатурным
   окружением; вызовы из обработчика fastboot. Для AArch64 LDY ориентируйтесь
   на восемь мест из таблицы 1.4 и на upstream-рецепт.
8. Проверьте, что изменение затрагивает только отчёт `FB LockState`, а не
   проверку подписи, загрузку ядра, AVB или постоянную запись. Если функция
   влияет на несколько потребителей, патч может быть небезопасен.

#### Capstone для быстрой проверки байтов

```bash
python3 - <<'PY'
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

dump = Path.home() / "honor-mtk-output/support-pack-<serial>/lk_a.bin"
data = dump.read_bytes()
file_off = 0x4acc0          # пример: MagicOS 9
bias = 0x481ffe00           # ТОЛЬКО для 7.1/9 из этого репозитория
md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for insn in md.disasm(data[file_off:file_off + 24], bias + file_off):
    print(f"{insn.address:#010x}  {insn.bytes.hex():<16} {insn.mnemonic:<8} {insn.op_str}")
PY
```

Для AArch64 используйте `CS_ARCH_ARM64`, `CS_MODE_ARM` и **файловые** смещения
LDY. Не подставляйте `bias` от 32-битного образа.

#### Поиск кандидатов по сигнатуре

Полезный якорь single-site — запись `c4 f8 04 51` (`STR.W R5, [R4, #4]`).
`lk::hint_fingerprint()` ищет именно его, но наружу это не выведено. Быстрый
поиск можно сделать так:

```bash
python3 - <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
data = p.read_bytes()
for needle_hex, label in [
    ("c4f80451", "STR R5,[R4,#4]"),
    ("054640b3", "MOV R5,R0; CBZ R0"),
    ("012000bf", "MOVS R0,#1; NOP"),
    ("012500bf", "MOVS R5,#1; NOP"),
]:
    needle = bytes.fromhex(needle_hex)
    hits = [i for i in range(0, len(data) - len(needle) + 1) if data.startswith(needle, i)]
    print(label, needle_hex, [hex(x) for x in hits[:20]], "total", len(hits))
PY "$PACK/lk_a.bin"
```

Проверьте кандидатов на обоих слотах. Если сигнатура встречается несколько раз
или не уникальна, **удлините сигнатуру контекстом до и после места патча**, а не
берите первый попавшийся offset. `find_site()` берёт первое вхождение, а
`identify()` идёт по `all_recipes()` в фиксированном порядке — две одинаковые
сигнатуры для разных сборок сделают второй рецепт недостижимым.

### 7.6. Шаг 4. Выбрать тип рецепта

**Single-site Thumb-2** — если новая сборка использует тот же шаблон инициализации
FB unlockstate, что 7.1/9/JDY:

- меняется одна 4-байтовая инструкция (или пара 16-битных);
- сигнатура — уникальные байты вокруг места;
- после патча нужен re-sign cert2 (это делает `unlock::execute()`);
- подходит для `all_recipes()`.

**Multi-site AArch64 + cert2 override** — если одной инструкции мало, как у LDY:

- несколько places в коде;
- обязательна точная проверка всего стокового образа по SHA-256;
- обязательна проверка финального SHA-256;
- в текущем коде только одна такая ветка — `patch_ldy()`. Для второго такого
  устройства лучше обобщить multi-site рецепт в данные + общую функцию, а не
  копировать `patch_ldy()`.

**Неизвестный/иной формат** (другой контейнер, другая архитектура, подписанный
иначе LK) — сначала отдельное исследование формата и cert-схемы. Не добавляйте
его в `all_recipes()` «на пробу».

### 7.7. Шаг 5. Сделать кандидат и независимый golden

1. Скопируйте сток в рабочий файл и измените только нужные байты вручную или
   отдельным скриптом.
2. Для single-site проверьте, что `unlock`-путь даст тот же результат:
   `patch()` меняет 4 байта, затем `re_sign_cert2()` пересобирает контейнер и
   дополняет его до размера исходного чтения.
3. Для cert2 используйте независимый oracle: upstream `liblk`/`lk-unlock` или
   закреплённый upstream-образ. Не считайте вывод собственной функции
   доказательством правильности: нужен хотя бы один независимый эталон.
4. Для LDY сверьте сток и результат с закреплёнными SHA-256 и размерами из
   `lk.rs`; уменьшение/увеличение размера должно совпадать с ожидаемым.
5. Сохраните:
   - `lk_<family>_original.bin` — полный стоковый контейнер;
   - `lk_<family>_patched.bin` — эталон **после патча кода, но до re-sign** (для
     single-site), если вы повторяете схему существующих golden-тестов;
   - при необходимости — эталон cert2 override/rebuild;
   - текстовый файл с происхождением, сборкой, хешами и командами проверки.

Большие бинарники допустимы, но проверьте размер и отсутствие лишних
персональных данных. Не заменяйте реальный фикстурный тест синтетическим
заголовком, если хотите доказать совместимость с прошивкой.

### 7.8. Шаг 6. Внести изменения в код

Ниже — шаблон для **single-site**. Замените `Foo`, `FOO`, адрес и байты на свои;
не копируйте пример с непроверенными значениями.

1. `core/src/model.rs` — добавьте вариант в `FpVariant` и строку в `label()`:

```rust
pub enum FpVariant {
    Magicos71,
    Magicos9,
    Magicos10Ldy,
    Magicos10Jdy,
    Magicos10Foo, // новый вариант
}
```

```rust
FpVariant::Magicos10Foo => "MagicOS 10 (FOO-XX, fb-unlock init @ 0x12345)",
```

2. `core/src/lk.rs` — константы сигнатур:

```rust
// Контекст вокруг места патча. Длина и sig_site_rel должны быть точными.
const SIG_FOO: &[u8] = &[
    /* байты до места (если есть), */ 0x05, 0x46, 0x40, 0xb3,
    /* байты после места: */ 0xc4, 0xf8, 0x04, 0x51,
];
const SIG_FOO_PATCHED: &[u8] = &[
    /* те же байты до, */ 0x01, 0x25, 0x00, 0xbf,
    /* те же байты после: */ 0xc4, 0xf8, 0x04, 0x51,
];
```

3. `recipe()` — заполните `site_offset` (информационный файловый offset для
   отчёта), `expected_before`, `replace_with`, `signature`, `sig_site_rel`:

```rust
FpVariant::Magicos10Foo => PatchRecipe {
    variant,
    site_offset: 0x12345,
    expected_before: [0x05, 0x46, 0x40, 0xb3],
    replace_with: [0x01, 0x25, 0x00, 0xbf],
    signature: SIG_FOO,
    sig_site_rel: 0,
},
```

`sig_site_rel` — смещение места патча внутри сигнатуры. Если сигнатура содержит
4 байта контекста до места, как `SIG_9`, это будет `4`.

4. `all_recipes()` — увеличьте длину массива и добавьте рецепт:

```rust
pub fn all_recipes() -> [PatchRecipe; 4] {
    [
        recipe(FpVariant::Magicos71),
        recipe(FpVariant::Magicos9),
        recipe(FpVariant::Magicos10Jdy),
        recipe(FpVariant::Magicos10Foo),
    ]
}
```

5. `identify()` — в `match r.variant` для patched-сигнатур добавьте
   `FpVariant::Magicos10Foo => SIG_FOO_PATCHED,`. Иначе уже пропатченный образ не
   будет распознан как `Patched`, и `unlock-plan` не сможет его пропустить.

6. `core/src/device.rs` — добавьте условие модели в `is_honor90_lite()` и тест в
   `supported_models_recognized()`. Не делайте условие слишком широким: модель —
   только первый фильтр, но она не должна захватывать чужие устройства.

7. `core/src/bin/honor_mtk_unlocker.rs` — добавьте алиас в `cmd_patch_lk()` и
   обновите `USAGE` и текст ошибки:

```rust
"foo" => lk::patch(&data, FpVariant::Magicos10Foo)?,
```

8. `README.md` / `CONTRIBUTING.md` — обновите таблицу поддерживаемых сборок и
   описание рецепта. Не указывайте «полностью поддерживается», пока нет
   проверки на живом устройстве и зелёных тестов.

9. Проверьте все `match` по `FpVariant`: компилятор укажет неисчерпывающие
   ветви в `label()`, `recipe()`, `identify()`. Для single-site `patch()` не
   требует отдельной ветви — он идёт по общему пути. Для multi-site потребуется
   отдельная ветвь в `patch()`.

#### Multi-site: что ещё нужно

- Добавить вариант в `FpVariant`, `label()`, `recipe()` и `identify()`.
- В `patch()` добавить ветвь для нового варианта (сейчас там особая ветвь только
  для `Magicos10Ldy`).
- Проверять точный размер и SHA-256 стока **до** любых изменений.
- Для каждого места проверять, что исходные байты соответствуют ожидаемым, либо
  доказывать это закреплённым SHA всего стока; после патча проверять SHA
  результата.
- Если cert2 не сходится, применять `cert::cert2_override()` к каждому
  несовпавшему cert2 и пересобирать контейнер.
- Не добавлять multi-site рецепт в `all_recipes()`: этот массив рассчитан на
  одиночные 4-байтовые места и фиксированную длину `[PatchRecipe; N]`.
- Исправить или явно задокументировать вывод `unlock::lk_plan()` для multi-site:
  сейчас он показывает `site_offset: 0x0` и общий текст шага.

### 7.9. Шаг 7. Тесты

Минимум для single-site:

```rust
#[test]
fn identifies_and_patches_foo() {
    let orig = fixture("lk_foo_original.bin");
    let patched = fixture("lk_foo_patched.bin");

    assert_eq!(identify(&orig), LkIdentity::Original(FpVariant::Magicos10Foo));
    assert_eq!(identify(&patched), LkIdentity::Patched(FpVariant::Magicos10Foo));

    let out = patch_auto(&orig).unwrap();
    assert_eq!(out.variant, FpVariant::Magicos10Foo);
    assert_eq!(out.site_offset, 0x12345);
    assert_eq!(out.before, [0x05, 0x46, 0x40, 0xb3]);
    assert_eq!(out.after, [0x01, 0x25, 0x00, 0xbf]);
    assert_eq!(out.data, patched, "golden должен быть независимым эталоном");

    let twice = patch_auto(&out.data).unwrap();
    assert!(twice.already_patched);
    assert_eq!(twice.data, out.data);
}
```

Плюс тесты:

- `patch()` чужого варианта на этом образе возвращает ошибку;
- `patch_auto()` на мусоре/неизвестном образе возвращает ошибку;
- сигнатура встречается в образе ровно один раз (иначе исправьте сигнатуру);
- хеш фикстуры совпадает с записанным в `tests/fixtures/README.md`;
- для multi-site: отказ при неверном размере, неверном SHA стока, отсутствии
  якоря; успешный результат совпадает с закреплёнными size и SHA;
- e2e с fake adb: для нового семейства нужен отдельный прогон или
  параметризация существующего теста. Текущий e2e жёстко использует
  `lk_71_a_original.bin` и `CRT-NX1`.

Команды проверки (когда установлены Rust и Flutter):

```bash
cd core
cargo test
cargo build --release

cd ../ui
flutter pub get
flutter analyze
flutter build linux --release
```

После этого — ручная проверка офлайн-команд:

```bash
CLI="$PWD/../core/target/release/honor_mtk_unlocker"
"$CLI" parse-lk tests/fixtures/lk_foo_original.bin
"$CLI" patch-lk tests/fixtures/lk_foo_original.bin --variant auto --out /tmp/lk_foo.patched.bin
cmp /tmp/lk_foo.patched.bin tests/fixtures/lk_foo_patched.bin
```

Помните: `cmp` с patched-фикстурой проверяет только патч кода; re-sign cert2
проверяется отдельно (`re_sign_cert2()`/e2e/независимый oracle).

### 7.10. Шаг 8. Проверка на устройстве

Только после зелёных тестов, независимого golden и чтения раздела 5.

1. Подключите телефон, проверьте `adb devices`, `check`.
2. Сделайте support pack или сохраните текущие `lk_a.bin`/`lk_b.bin` в надёжное
   место. Это резервная копия, но **не** гарантия восстановления.
3. Запустите read-only план:

```bash
"$CLI" unlock-plan --out "$OUT" --apk "$APK"
```

4. Убедитесь, что:
   - оба слота распознаны как ожидаемый `Original(...)`;
   - `proceed: true`;
   - в шагах нет `unknown`;
   - для single-site offset совпадает с вашим анализом;
   - для LDY вы независимо проверили SHA-256 стока (план этого не делает).
5. Только затем:

```bash
"$CLI" unlock --out "$OUT" --danger-do-it --apk "$APK" > "$OUT/unlock-report.json"
```

6. Проверьте отчёт: `readback_ok: true`, `writes` содержит ожидаемые слоты,
   `backups` указывает на существующие файлы.
7. Перезагрузите телефон вручную. После загрузки:

```bash
adb wait-for-device
adb shell getprop ro.boot.flash.locked   # ожидается 0, если патч сработал
```

8. Если патч не сработал или телефон не загружается — не повторяйте запись
   вслепую. Зафиксируйте состояние, отчёт, backup-файлы и обратитесь к
   специалисту по восстановлению. Автоматического restore в инструменте нет.

Не заявляйте в PR, что устройство разблокировано, если проверка на живом
устройстве не проводилась. Для нового железа это особенно важно: статический
анализ и golden-тест доказывают формат и байты, но не поведение загрузчика.

### 7.11. Шаг 9. Оформить PR

В PR укажите:

- модель, регион/сборку, `ro.product.device`, `ro.board.platform`,
  `ro.soc.model`, версию MagicOS/Android, слот;
- SHA-256 `lk_a.bin` и `lk_b.bin`, одинаковы ли слоты;
- что изменено: файлы, вариант `FpVariant`, сигнатура/смещения, нужен ли
  cert2 override, архитектура;
- какие тесты добавлены и как проверен golden (независимый источник);
- результаты e2e и ручной проверки, включая то, что **не** проверено;
- риски/ограничения: непроверенные сборки, отсутствие rescue и т. п.;
- приложите только LK-дампы и текстовые артефакты; не прикладывайте `seccfg`,
  `oeminfo` и другие разделы.

---

## 8. Диагностика типовых ошибок

| Симптом | Вероятная причина | Что делать |
|---|---|---|
| `no device in adb mode` | Нет подключения, выключена отладка или телефон в другом режиме | Проверить кабель/порт, включить USB debugging, `adb devices`. |
| `unauthorized` | Не подтверждён запрос на телефоне | Разблокировать экран, нажать «Allow USB debugging», переподключить. |
| `offline` | Сбой adb-соединения | Переподключить кабель, при необходимости перезапустить adb-сервер вручную. |
| `multiple devices connected` | Подключено больше одного телефона | Оставить ровно одно устройство. |
| `unsupported model` в `check` | Модель не входит в `is_honor90_lite()` | Для портирования — support pack через мастер; для работы — добавить модель только вместе с рецептом LK. |
| `Snapdragon / non-MediaTek device` | `is_mtk == false` | Инструмент не поддерживает такие устройства; не пытаться обойти проверку. |
| `adb ... failed` при `fetch-adb` | Нет сети, прокси или доступа к `dl.google.com` | Установить `adb` из пакета дистрибутива или указать `ADB=/path/to/adb`. |
| `persist.log.tag=...: DFRoot will refuse` | Свойство начинается с `S` и не сменилось | Проверить `adb shell getprop persist.log.tag`; `prepare_dfroot()` пытается поставить `V`. |
| `root channel never reached uid=0` | Не нажата «Launch root», DFRoot несовместим, телефон заблокирован | Повторить попытку, нажать кнопку вручную, проверить экран; в GUI до трёх попыток. |
| `partition 'lk_a' not found` | Нестандартные имена разделов или нет root | Проверить `partitions`; для `lk_a`/`lk_b` имена должны существовать. |
| `Unknown` в `parse-lk`/`unlock-plan` | Нет сигнатуры для этой сборки | Не патчить. Собрать support pack, вывести сигнатуру/рецепт, добавить тест. |
| `proceed: false` | Один из слотов `Unknown` или отсутствует | Посмотреть `why_not`, сравнить `lk_a` и `lk_b`; при необходимости добавить рецепт для второй сборки. |
| `patch site ... does not match expected original` | Образ не тот, сигнатура совпала случайно или изменился контекст | Остановиться, заново вывести сигнатуру/смещение, не ослаблять проверку. |
| Support pack создан, но LK-файлов нет | Root не получен или чтение не удалось | Смотреть `root_status`, `failures`, `notes`; повторить после успешного root. |
| `readback mismatch after write` | Запись не дошла, сбой блочного устройства, неверный размер/смещение | Не повторять вслепую; сохранить backup и лог; восстановление — отдельными средствами. |
| `PKGBUILD` не находит `$srcdir/honor-tool` | Каталог/архив называется иначе | Клонировать в `honor-tool` или исправить `make-src.sh`/`PKGBUILD`; см. раздел 2.5. |
| `txwin-discover.py`: `No module named capstone` | Не установлены Python bindings | `python3 -m pip install capstone`. |

---

## 9. Финальный чек-лист

**Перед первым запуском на телефоне**

- [ ] Прочитаны раздел 1 и раздел 5; понятно, что патч не постоянный и не
      меняет `USER LockState`.
- [ ] Телефон — ваш или есть явное разрешение; есть план восстановления.
- [ ] Для NLA-LX2P прочитан раздел 1.5: cert2 override не гарантирован, а путь
      восстановления (BROM/DA/сервис) проверен заранее.
- [ ] Сделан support pack или иной backup обоих слотов; reserved-файлы сохранены
      вне папки сборки.
- [ ] `adb devices` показывает ровно одно `device`.
- [ ] `ro.boot.flash.locked` проверен вручную (для CLI).
- [ ] Для нового рецепта есть независимый golden и зелёные тесты.

**Для нового single-site устройства**

- [ ] `FpVariant` и `label()` дополнены.
- [ ] `SIG_*`, `SIG_*_PATCHED`, `recipe()`, `all_recipes()`, `identify()`
      дополнены.
- [ ] Сигнатура уникальна в обоих слотах.
- [ ] `is_honor90_lite()` и тест модели дополнены.
- [ ] CLI `--variant`/usage и README обновлены.
- [ ] Добавлены golden-тест, тест идемпотентности, тест отказа чужого варианта.
- [ ] Проверено, что `patch-lk` (без re-sign) и `unlock` (с re-sign) не
      перепутаны в ожиданиях и документации.
- [ ] E2E или ручной fake-adb прогон подтверждает запись обоих слотов и
      readback.
- [ ] На живом устройстве: `unlock-plan` → `unlock --danger-do-it` → reboot →
      проверка `ro.boot.flash.locked`.

**Для multi-site устройства**

- [ ] Точный размер и SHA-256 стока проверяются до патча.
- [ ] Все места патча и их исходные байты подтверждены.
- [ ] Cert2 override/rebuild проверен независимым oracle.
- [ ] Точный размер и SHA-256 результата закреплены в коде и тестах.
- [ ] Нет ложного попадания в `all_recipes()`; план не выдаёт `site_offset: 0x0`
      как настоящий адрес (или это явно исправлено).
- [ ] Есть полный фикстурный тест `patch_*`, а не только проверка констант.

**Для PR**

- [ ] Приложены только `lk_a.bin`, `lk_b.bin`, manifest/шаблон и текстовые
      доказательства.
- [ ] Указано, что проверено на живом устройстве, а что нет.
- [ ] Не заявлена поддержка сборок, для которых нет сигнатуры/хеша и теста.

---

## Приложение: быстрые ссылки на исходники

- Ядро и рецепты: [`core/src/lk.rs`](../core/src/lk.rs),
  [`core/src/cert.rs`](../core/src/cert.rs),
  [`core/src/unlock.rs`](../core/src/unlock.rs).
- Устройство и разделы: [`core/src/device.rs`](../core/src/device.rs),
  [`core/src/partition.rs`](../core/src/partition.rs),
  [`core/src/adb.rs`](../core/src/adb.rs).
- Протокол и support pack: [`core/src/proto.rs`](../core/src/proto.rs).
- CLI: [`core/src/bin/honor_mtk_unlocker.rs`](../core/src/bin/honor_mtk_unlocker.rs).
- GUI: [`ui/lib/src/wizard/wizard_screen.dart`](../ui/lib/src/wizard/wizard_screen.dart),
  [`ui/lib/src/services/honor_backend.dart`](../ui/lib/src/services/honor_backend.dart).
- Тесты: [`core/tests/e2e_fake_dev.rs`](../core/tests/e2e_fake_dev.rs),
  [`core/tests/fixtures/README.md`](../core/tests/fixtures/README.md).
- Внешние материалы: [CONTRIBUTING.md](../CONTRIBUTING.md),
  [README.md](../README.md), [NOTES_SECWORLD.md](../NOTES_SECWORLD.md),
  [TXWIN_HANDOFF.md](../mtk-re-tools/TXWIN_HANDOFF.md).
