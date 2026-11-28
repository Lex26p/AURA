# AURA Core0 · Release Candidate 1

Целевой профиль — Ubuntu 26.04 amd64, Linux System V AMD64, ELF64, Core0/Mod/1. Bootstrap написан на Python 3. Исполняемое приложение — самостоятельный статический ELF с минимальным входом `_start`. Команды ниже выполняются из корня поставки.

## Проверка архива

Доверенный SHA-256 архива указан в итоговом отчёте W7. Файл контрольной суммы находится рядом с архивом. После его проверки распакуйте архив в новый каталог. Внутренний RELEASE.json перечисляет SHA-256 каждого файла и связывает комплект с Validation Manifest.

```sh
sha256sum -c AURA-Core0-RC1.sha256
tar -xzf AURA-Core0-RC1.tar.gz
cd AURA-Core0-RC1
python3 -c 'from pathlib import Path; import hashlib,json; m=json.loads(Path("RELEASE.json").read_bytes()); assert all(hashlib.sha256(Path(p).read_bytes()).hexdigest()==h[7:] for p,h in m["files"].items()); print(len(m["files"]), "files verified")'
```

## Зависимости и сборка

Для Bootstrap требуются системный Python 3, sqlite3 из его стандартной библиотеки, python3-jsonschema с зависимостями, GNU binutils и LLVM objdump 21 для строгого профиля W4/W5. Пакеты GCC и bubblewrap используются в квалификационных экспериментах ABI и изоляции. Версии и двоичные SHA инструментов записаны в Build Manifest каждой программы. При замене системных инструментов требуется заново квалифицировать профиль.

```sh
sudo apt-get update
tr -d '\r' < w7/toolchain-packages.txt | xargs sudo apt-get install --no-install-recommends
sudo apt-get install python3-venv bubblewrap
python3 -m venv --without-pip --system-site-packages /tmp/aura-core0-python
. /tmp/aura-core0-python/bin/activate
python3 -X pycache_prefix=/tmp/aura-core0-bytecode -m compileall -q w1 w2 w3 w4 w5 w6 w7
sh w7/aura build w5/examples/F-modules.cj1 --output /tmp/aura-build/program
sh w7/aura validate w5/examples/F-modules.cj1 --output /tmp/aura-build/program
/tmp/aura-build/program
echo "$?"
```

Для F-modules ожидается код 109 при пустых stdout и stderr. Команда `build` записывает также `program.build/`, `program.manifest.json` и `program.w7.json`. Отдельная команда `validate` проверяет сохранённые файлы по выбранному источнику. Опция `--revision` привязывает запуск к конкретному снимку. Коды самого CLI — 0 для Accepted, 1 для Rejected, 2 для Unknown. Диагностики и область проверенных стадий передаются в JSON.

## Редактируемый проект

SQLite хранит неизменяемые объекты CJ1 и опубликованные ревизии. Для компиляции владелец выбирает проект и при необходимости ревизию. Временный экспорт передаёт в W5 проверенное замыкание.

```sh
python3 -B -m w7.store import /tmp/aura-project.sqlite w5/examples/F-modules.cj1 --request first
sh w7/aura build /tmp/aura-project.sqlite --project w5modules --output /tmp/aura-db/program
```

[Чтение и изменение по устойчивым ID, транзакции и восстановление](store.md)

## Файлы квалификации

- `w7/AUDIT.md` — первоначальный аудит.
- `w7/results/build-manifest.json` — исходные и машинные идентичности сборок.
- `w7/results/validation-manifest.json` — привязка независимых наборов испытаний к результатам.
- `w7/corpus/`, `w7/heldout/`, `w7/artifacts/` — исходные программы и свидетельства.
- `w7/results/freeze.json` — идентичность реализации до создания независимого корпуса.
- Сопроводительные W7_ACCEPTANCE.md и протоколы проверки распакованного архива поставляются рядом с релизом. Их идентичности можно проверить по внешнему файлу итогов.

Для повторения испытаний используйте отдельную распакованную копию. В ней инструменты сохранят новые отчёты с собственными временными метками. В рабочем проекте `python3 -B w7/isolated.py w7.<модуль>` переносит исходную базу на временную файловую систему Linux и оставляет результаты W7 в рабочей папке.

```sh
python3 -B -m w7.historical
python3 -B -m w7.corpus_suite
python3 -B -m w7.mod_suite
python3 -B -m w7.store_suite
python3 -B -m w7.numeric
python3 -B -m w7.abi
python3 -B -m w7.mutations
python3 -B -m w7.stability
python3 -B -m w7.holdout
python3 -B -m w7.coverage
python3 -B -m w7.edges
python3 -B -m w7.memory_budget
python3 -B -m w7.baseline
```

## Пределы

Входной профиль ограничивает документ 16 МиБ, замыкание CJ1 — 64 МиБ. Дополнительные бюджеты RC1, рамка вызова, предел пути стека и ограничения внешнего процесса перечислены в `w7/runner.py` и протоколе стабильности. Динамический оракул ограничен шагами и материализацией значений. Полные числовые потоки обрабатывает отдельный числовой наблюдатель. Проверяющая сторона различает конкретное нарушение и исчерпание бюджета.

Контроль относится к протестированному профилю, наблюдаемым эффектам и указанным входам. Релиз не квалифицирует другие процессорные архитектуры, операционные системы, Mod/2, динамическую память и полноценный self-hosting.

