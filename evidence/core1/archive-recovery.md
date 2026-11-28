# Восстановление Core0 RC1

Архив фиксирует активную часть Git-ревизии `e02bfc00b1d02cf99e574301dfcb4d2d6d1eaad3`. Перенос сохранил 1 141 путь с исходными идентификаторами Git-объектов и режимами файлов. Дерево архива имеет Git ID `30a043a0308a20f90051edafcdeff7963ac1cd17`. Исторические проекты, уже лежавшие в `archive/` до этой ревизии, доступны по прежним путям. Для проверки происхождения нужна история Git, включающая исходную ревизию. [Машинный протокол](archive-check.json)

| Состав | Размещение относительно `archive/core0-rc1/` |
|---|---|
| Нормативные Core0 и CJ1/1, типы, операции и результаты | `spec/Core0.md`, `spec/CJ1.md`, `catalog/`, `schemas/`, `manifests/` |
| Bootstrap Stage 0, тесты и RC1 | `w1/`–`w7/`, `fixtures/`, `oracle/`, `platform/`, `tests/`, `tools/`, `w7/release/`, `evidence/bootstrap/w8.10/stage0-identity.json` |
| Нативные исходники | `native/cj1/`, `native/frontend/`, `native/semantic/`, `native/backend/`, `native/driver/`, `native/stage1/`, `native/stage2/` |
| Исходная Stage 1 и принятая пара компиляторов | `evidence/bootstrap/w8.9/aura-stage1`, `evidence/bootstrap/w8.10/aura-stage1` и `aura-stage2` с манифестами |
| Свидетельства выполнения | Отчёты W0–W7 и W8.1 в архивном корне, W8.2–W8.10 в `evidence/bootstrap/`. Снимок исходников, физический план, 107 объектов, квалификационные ELF и контрольные суммы находятся в `evidence/bootstrap/w8.10/` |

## Проверка на Linux x86-64

Команды выполняются из корня Core1. Для проверки целостности достаточно Git и Python. Для исполнения нужны Linux user/mount namespaces, bubblewrap с поддержкой временного overlay, инструменты принятого Bootstrap и его Linux ABI. Проверка проведена в WSL2 Ubuntu 26.04.1 с bubblewrap 0.11.1. Хеши инструментов закреплены в архиве. [Идентичность платформы](../../archive/core0-rc1/evidence/bootstrap/w8.10/stage0-identity.json)

```sh
python3 -B tools/core0_verify.py
sh tools/core0-stage2 --version
python3 -B tools/core0_verify.py --recover
```

Первая команда проверяет исходную ревизию в истории, пути, Git-режимы и содержимое файлов в рабочей копии, затем все 34 записи `SHA256SUMS`. При проверке Git-текста учитывается разрешённая нормализация переводов строки. Для каждого артефакта выпуска проверяются реальные байты файла.

С опцией `--recover` проверяющий открывает сохранённый снимок компилятора и физический план в исходной раскладке. Затем Stage 2 с пустым кешем собирает проект `bootstrapMeter`. Полученный ELF выполняется отдельным процессом. С архивным образцом побайтно совпали 19 файлов, включая ELF, манифест, IR и объектные файлы. Код выхода программы равен `57`, stdout — два байта `39 00`, stderr пуст. SHA-256 ELF равен `39daa95b7d4d61c157cc340ba4517eaf2a7c36c284b04316c5f197ba130fa862`. [Образцы W8.10](../../archive/core0-rc1/evidence/bootstrap/w8.10/stage2-programs.json) · [Результат R2](archive-check.json)

## Сборка старого проекта

```sh
sh tools/core0-stage2 build archive/core0-rc1/native/stage2/examples/modules.cj1 \
  --clean --output build/core0/modules
```

Поставляемый ELF запускает адаптер по абсолютному имени `/mnt/c/Projects/AURA/native/stage2/adapter.py`. Команда создаёт этот путь только внутри частного пространства монтирования дочернего процесса. Путь разрешается в архивный адаптер. Благодаря этому работают исходные проверки родительского процесса, манифеста и хешей платформенных файлов. Архив доступен для чтения. Артефакты проекта сохраняются вне архива, например в `build/core0/`. Доступ к пользовательскому пространству монтирования зависит от настроек Linux. Сами команды Core0 и сохранённые ELF остаются прежними.

## Полное воспроизведение Stage 2

Для сборки самого компилятора важен также абсолютный путь, встроенный в платформенный хост при компоновке. Команда ниже в отдельном пространстве монтирования восстанавливает прежний корень из архива. Git-история и архив доступны для чтения, результаты попадают в указанный каталог сборки. Этот режим сохраняет исходные имена файлов при формировании BuildID.

```sh
sh tools/core0-replay build/core0/full-replay sh -ec '
  r=evidence/bootstrap/w8.10
  mkdir -p build/source
  python3 -m zipfile -e "$r/compiler-source.zip" build/source
  python3 -B -m native.stage2.build --compiler "$r/aura-stage1" \
    --snapshot build/source --graph-proof "$r/native-mod1.json" \
    --partition "$r/physical-partition.json" --output build/stage2
  cmp build/stage2/aura-stage2 "$r/aura-stage2"
  cmp build/stage2/aura-stage2.manifest.json "$r/aura-stage2.manifest.json"
'
```

Две полные сборки компилятора с побайтным сравнением относятся к приёмке W8.10. В R2 повторены проверка исходных материалов и сборка одного старого приложения сохранённым Stage 2. [Отчёт W8.10](../../archive/core0-rc1/evidence/bootstrap/W8.10_ACCEPTANCE.md) · [Свидетельство двух сборок](../../archive/core0-rc1/evidence/bootstrap/w8.10/reproducibility.json)
