# AURA V1.9 · Подключаемые процессы адаптеров

Приложение «Архив» читает документ из выданного файла и сохраняет его под новым ключом в базе записей. Получение текста, добавление, поиск, подсчёт и перечисление записей проходят через один локальный протокол. Имена адаптеров поставляет каталог конкретного проекта. Владелец может зарегистрировать новый исполняемый файл в уже собранном ядре.

## Запуск поставки

Распакуйте архив и перейдите в каталог `v1.9`. Для сквозной демонстрации нужен Python 3.9+ из стандартной поставки. В первом вызове ниже скрипт создаёт временные ресурсы, запускает оба штатных адаптера и отдельные тестовые процессы сбоя и тайм-аута. Второй вызов реконструирует приложение из записи работы ИИ. Выбирайте команду для своей ОС.

```powershell
python tests/acceptance.py bin/windows/aura.exe
python tests/ai_replay.py bin/windows/aura.exe
```

```sh
python3 tests/acceptance.py ./bin/linux/aura
python3 tests/ai_replay.py ./bin/linux/aura
```

В WSL2 рабочие данные для выданных файлов размещайте на поддерживаемой локальной файловой системе Linux, например в домашнем каталоге Ubuntu. Для диагностического просмотра скопируйте `evidence/offline/project.aura` в новый каталог. Команда `aura КАТАЛОГ replay day` восстановит запуск по журналу. Через `journal day` можно посмотреть фактические данные, возвращённые адаптерами.

## Раскладка

| Путь | Назначение |
| --- | --- |
| `src/`, `windows/`, `linux/` | Вычислительная модель, реестр, независимая проверка, управление полномочиями, платформенный запуск и хранение |
| `adapters/` | Самостоятельно собираемые процессы, поддержка протокола и формат базы записей |
| `bin/windows/`, `bin/linux/` | Исполняемое ядро, подкаталог `adapters` со штатными процессами и `fixtures` для испытаний |
| `demo/*-manifest.json` | Публичные декларации базы и файлового чтения |
| `demo/archive-template.json`, `demo/task.txt`, `demo/archive.json` | Шаблон владельца, задание и программа, созданная ИИ |
| `tests/`, `evidence/` | Воспроизводимые испытания, отчёты и фактический протокол автора |

## Установка возможности

Команда владельца имеет форму `aura PROJECT register MANIFEST INSTALL_CONFIG`. Ядро сверяет указанный SHA-256 с конкретным исполняемым образом, запускает его для обнаружения и сравнивает опубликованный манифест с ожидаемым. При регистрации данные приложения процессу не выдаются. Команда `catalog` возвращает типы и операции. Права на ресурсы выдаются после принятия модели командой `grant REV ALIAS CONFIG`.

Пример для Linux ниже регистрирует два штатных адаптера и выполняет один полный путь от файла до базы. Собственная рабочая директория создаётся для каждого запуска. На Windows CLI и JSON-поля те же. В физической конфигурации указывается абсолютный путь к PE x64.

```sh
A=./bin/linux/aura
W=$(mktemp -d)
P="$W/project"
"$A" "$P" new

for pair in 'file aura-file-reader' 'db aura-record-db'; do
    set -- $pair
    WORKER="$(pwd)/bin/linux/adapters/$2"
    python3 -c 'import hashlib,json,pathlib,sys; p=pathlib.Path(sys.argv[1]); print(json.dumps({"executable":str(p),"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"timeoutMs":4000}))' "$WORKER" > "$W/install.json"
    "$A" "$P" register "demo/$1-manifest.json" "$W/install.json"
done

"$A" "$P" catalog
"$A" "$P" init demo/archive.json
"$A" "$P" deploy archive-example-01
"$A" "$P" start day R1
cp demo/document.txt "$W/input.txt"
touch "$W/records.bin"
python3 -c 'import json,sys; print(json.dumps({"resource":sys.argv[1],"allowWrite":False,"maxBytes":4096}))' "$W/input.txt" > "$W/read.json"
python3 -c 'import json,sys; print(json.dumps({"resource":sys.argv[1],"allowWrite":True,"maxBytes":4096}))' "$W/records.bin" > "$W/write.json"
"$A" "$P" grant R1 source "$W/read.json"
"$A" "$P" grant R1 writer "$W/write.json"

printf '%s\n' '{}' > "$W/empty.json"
printf '%s\n' '"A-19"' > "$W/key.json"
"$A" "$P" step day 1 pull "$W/empty.json"
ID=$("$A" "$P" ops day | python3 -c 'import json,sys; print(max(json.load(sys.stdin),key=lambda op:op["position"])["id"])')
"$A" "$P" dispatch day "$ID"
"$A" "$P" step day 3 save "$W/key.json"
ID=$("$A" "$P" ops day | python3 -c 'import json,sys; print(max(json.load(sys.stdin),key=lambda op:op["position"])["id"])')
"$A" "$P" dispatch day "$ID"
"$A" "$P" state day
"$A" "$P" export-offline "$W/review"
"$A" "$W/review" replay day
```

В примере дайджест вычисляется для уже доверенной локальной поставки. При установке стороннего адаптера владелец сверяет исполняемый файл и манифест по своему доверенному источнику. Для другого живого развёртывания выбирайте уникальное имя `deploy`. Новому поколению программы адаптера назначается отдельная идентичность. Формат установки и спецификация обмена даны в [описании протокола](PROTOCOL.md).

## Сборка

Требуются CMake 3.20+, компилятор C++17 и SDK платформы. Для Linux нужны GCC, Ninja, заголовки OpenSSL и поддержка статической линковки для дочерних образов. Готовое ядро Linux использует системную `libcrypto.so.3`. Платформенные предпосылки для запуска процессов описаны в [архитектуре](ARCHITECTURE.md).

```powershell
cmake -S . -B build-win -G "Visual Studio 18 2026" -A x64
cmake --build build-win --config Release --parallel
ctest --test-dir build-win -C Release --output-on-failure
```

```sh
cmake -S . -B ~/aura19-build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build ~/aura19-build --parallel
ctest --test-dir ~/aura19-build --output-on-failure
```

Для независимой сборки ядра укажите `-DAURA_BUILD_ADAPTERS=OFF -DBUILD_TESTING=OFF`. Для сборки только штатных процессов выберите исходный каталог `-S adapters` и другой каталог сборки. У образцов общий строгий JSON-кодек. Реализация другого адаптера может использовать любой язык, способный выпустить совместимый с платформенным профилем исполняемый образ и поддержать протокол.

[Результаты приёмки](evidence/RESULTS.md) · [Сеанс автономного ИИ](evidence/ai/REPORT.md) · [Формат базы и границы долговечности](adapters/RECORDS.md)
