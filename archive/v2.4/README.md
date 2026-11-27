# AURA V2.4 — Application Data Foundation

AURA хранит данные приложения в собственных типизированных коллекциях. Схему, запрос, пакет изменений и миграцию можно передать ядру как структурированные значения. В демонстрационном трекере чистые события B/S/C строят запрос задач проекта и транзакцию регистрации нового участника. Выполняются связи, индексы, контракт владельца и атомарная фиксация.

[Архитектура и границы гарантий](ARCHITECTURE.md) · [Схемы и миграции](DATA-MODEL.md) · [Запросы и индексы](DATA-QUERIES.md) · [Демонстрационный проект](demo/projects/README.md) · [Приёмка](evidence/RESULTS.md) · [Производительность](DATA-PERFORMANCE.md) · [Протокол разработки ИИ](evidence/ai/REPORT.md)

## Первый запуск

Из распакованного каталога `v2.4` выполните команды ниже. В PowerShell задайте `$aura = ".\bin\windows\aura.exe"` и запускайте команды через `& $aura`. В bash задайте `aura=./bin/linux/aura` и используйте `"$aura"`. Подставьте подходящий вызов вместо слова `aura` в первой колонке. Каталог `tracker` должен быть новым.

```text
aura tracker new
aura tracker d-init demo/projects/schema.json
aura tracker init demo/projects/application.json
aura tracker d-tx demo/projects/01-team.json
aura tracker d-tx demo/projects/02-schedule.json
aura tracker d-tx demo/projects/03-work.json
aura tracker d-call R1 projectTasks demo/projects/project-input.json query
aura tracker d-call R1 inviteMember demo/projects/invite-input.json tx
aura tracker d-query demo/projects/bystatus.json
aura tracker d-audit
aura tracker d-replay
```

`projectTasks` возвращает три задачи проекта Atlas. На пятой позиции истории `inviteMember` создаёт ещё одного пользователя. Повтор той же команды выдаёт прежнюю квитанцию. Сохранённый образ примера можно открыть без подготовки командой `aura evidence/offline d-replay`.

## Интерфейс

| Команда проекта | Назначение |
|---|---|
| `d-info` | Прочитать схему, контракты владельца, текущую позицию и число записей. |
| `d-tx FILE`, `d-query FILE` | Опубликовать пакет изменений или исполнить проверяемый запрос. |
| `d-call REV EVENT FILE query\|tx` | Вычислить план принятым событием B/S/C и применить его к данным этого проекта. |
| `d-preview FILE`, `d-migrate FILE` | Проверить кандидат и увидеть эффект для коллекций либо зафиксировать миграцию. Для предварительного просмотра в документе нужен `kind`. |
| `d-contract FILE` | Закрепить обязательные свойства полей и предикаты запрещённых строк. Принимается только через интерфейс владельца. |
| `d-grant SESSION inspect\|propose\|query [ENTITY]`, `d-revoke SESSION` | Выдать и отозвать полномочия сеанса. Ограничение по сущности поддерживает чтение. Переход к связанной сущности требует права её чтения. |
| `d-accept SESSION HASH` | Вновь проверить и принять конкретный кандидат ИИ. |
| `d-audit`, `d-replay`, `export-offline DIR` | Восстановить и проверить состояние или создать автономную копию в новом каталоге. |

Пример ограничения — владелец требует сохранения уникальности электронной почты. Для закладываемого после демонстрации контракта `base` равен 5. На другом снимке укажите актуальную позицию из `d-info`.

```json
{"id":"identity-policy","base":5,"requires":[{"entity":"Users","field":"email","type":"Text","unique":true}],"forbid":[]}
```

Сеанс ИИ использует `DATA-INFO`, `DATA-QUERY <план>` и `DATA-PROPOSE <команда>` в штатном брокере `ai-serve`. У предложения есть `kind` (`init`, `tx` или `migrate`), уникальный `id` и базовая позиция `base`. Требования хранятся в проекте отдельно от полномочий сеанса. [Фактический обмен с брокером](evidence/ai/data-session.jsonl)

## Сборка и тесты

Исходники и нативные исполняемые файлы под Windows x64 и Linux x86_64 входят в комплект. В проекте нужен C++17 и CMake от 3.20. Для указанного ниже генератора Windows нужен CMake от 4.2. Python от 3.9 используется для приёмочных сценариев и сбора измерений. Linux-сборка всего ядра использует заголовки OpenSSL 3, библиотеку `libcrypto.so.3` и системные потоки. Слой данных обходится без отдельного сервера хранения.

Windows, из PowerShell с Visual C++ x64:

```powershell
cmake -S . -B build -G "Visual Studio 18 2026" -A x64
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
cmake --install build --config Release --prefix .
```

Ubuntu x86_64:

```sh
cmake -S . -B ~/aura24-build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build ~/aura24-build --parallel
ctest --test-dir ~/aura24-build --output-on-failure
cmake --install ~/aura24-build --prefix "$PWD"
```

Для адресной проверки готовой поставки в Linux выполните `python3 tests/data_acceptance.py bin/linux/aura`, а на Windows — `python tests/data_acceptance.py bin/windows/aura.exe`. Замеры запускает `tests/data_performance.py` с путём к поставленному `aura_data_bench` и ключом `--output` для нового файла результатов. Для полного CTest собираются также тестовые исполняемые файлы.

Точка входа ядра находится в [main.cpp](src/main.cpp). Основные новые части — [модель данных](src/data_model.cpp), [планировщик запросов](src/data_query.cpp), [журнал и восстановление](src/data_store.cpp), [ограничения владельца](src/data_contract.cpp) и [API полномочий](src/data_api.cpp). Идентификатор `AURA23` в демонстрационных событиях обозначает сохранённый формат вычислительной модели. Кадры нового слоя данных имеют собственный формат `ADF1`.
