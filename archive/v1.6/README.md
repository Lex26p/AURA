# AURA V1.6 · ограниченные итерации и составные алгоритмы

Версия исполняет один и тот же типизированный алгоритм на Windows x64 и Linux x64. В модели появились итерация с условием остановки и пределом, ленивое логическое «или», целочисленные частное и остаток, а также обработка предметной ошибки по точному коду. ИИ может исследовать состав алгоритма и сравнить две реализации до допуска ревизии.

[Устройство вычислительной модели](ARCHITECTURE.md) · [Результаты испытаний](evidence/RESULTS.md) · [Работа ИИ-разработчика](evidence/ai/REPORT.md)

## Запуск готовой поставки

Распакуйте архив и перейдите в каталог `aura-v1.6`. В рабочей копии ему соответствует `C:\Projects\AURA\v1.6`. Готовые сборки — [Windows PE](bin/windows/aura.exe) и [Linux ELF](bin/linux/aura). Формат манифеста — `AURA16`, версия образа проекта — 16. Контрольные суммы сборок, системные библиотеки и сведения о машине приведены в [паспорте сборки](evidence/environment.txt). Для этой версии следует создать новый проект.

В Windows PowerShell следующий пример исполнит и воспроизведёт заказ.

```powershell
$exe = '.\bin\windows\aura.exe'
$p = Join-Path $env:TEMP ('aura16-' + [guid]::NewGuid())
& $exe $p init .\demo\orders.json
& $exe $p start orders R1
& $exe $p batch orders .\demo\orders-events.json 1
& $exe $p state orders
& $exe $p replay orders
```

В Bash под Linux следующий пример обработает числовую коллекцию.

```bash
exe=./bin/linux/aura
p=$(mktemp -d "$HOME/aura16-project.XXXXXXXX")
"$exe" "$p" verify demo/analytics.json
"$exe" "$p" init demo/analytics.json
"$exe" "$p" start analytics R1
"$exe" "$p" batch analytics demo/analytics-events.json 1
"$exe" "$p" replay analytics
```

Чтобы запустить алгоритм, созданный ИИ, укажите при `init` файл [algorithm.json](evidence/ai/algorithm.json). Готовая [короткая история](demo/algorithm-events.json) подаётся через `batch` и содержит успешный расчёт и отказ при исчерпании предела. Эталонный пустой шаблон и требования владельца также сохранены. [Примеры для аналитики и заказов](demo/APPLICATIONS.md) · [Пустой шаблон задачи C](demo/algorithm-template.json) · [Задание для ИИ](demo/algorithm-task.txt)

## Сборка из исходников

Нужны CMake и компилятор C++17. Для сборки без тестов добавьте `-DBUILD_TESTING=OFF`. В полном режиме требуется Python 3.9 или новее с его стандартной библиотекой. Пакет содержит собственные исходники ядра, два платформенных адаптера, модели и данные приёмки.

**Windows x64.** В Developer PowerShell для Visual Studio с установленными инструментами C++ x64 и Windows SDK выполните следующие команды. В проверенной среде использовался генератор Visual Studio 18 2026.

```powershell
cmake -S . -B build-win -G "Visual Studio 18 2026" -A x64
cmake --build build-win --config Release --parallel
ctest --test-dir build-win -C Release --output-on-failure -V
```

**Linux x86_64.** В Ubuntu нужны C++17, Ninja и заголовки OpenSSL (`libssl-dev`). Готовый ELF использует системные OpenSSL 3 и libstdc++. Команды помещают временные проекты на файловую систему домашнего каталога.

```bash
build="$HOME/build-aura16"
export TMPDIR="$build/tmp"
mkdir -p "$TMPDIR"
cmake -S . -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++
cmake --build "$build" --parallel
ctest --test-dir "$build" --output-on-failure -V
```

**Прямая сверка платформ.** На каждой ОС запустите `python tests/scenarios.py <путь-к-ядру> --parity <файл.json>`. Сравните полученные файлы побайтно. `python tests/ai_replay.py <путь-к-ядру>` создаёт проект заново из пустого шаблона, воспроизводит зафиксированные запросы через локальный канал, проверяет байты закрытого образа, затем применяет новые входные данные.

## Карта исходников

| Область | Расположение |
| --- | --- |
| Значения, загрузчик и исполнитель | [value.cpp](src/value.cpp), [model.cpp](src/model.cpp), [execution.cpp](src/execution.cpp), [semantics.hpp](src/semantics.hpp) |
| Структура, типы, свойства и сценарии | [validation-static.hpp](src/validation-static.hpp), [validation.cpp](src/validation.cpp) |
| AI Development Core и сравнение кандидатов | [development.cpp](src/development.cpp), [inspection.cpp](src/inspection.cpp) |
| CLI, ревизии, снимки и журнал | [main.cpp](src/main.cpp), [run.cpp](src/run.cpp) |
| Доступ к ОС | [Windows-хранилище](windows/store.cpp), [Windows-канал](windows/channel.cpp), [Linux-хранилище](linux/store.cpp), [Linux-канал](linux/channel.cpp) |
| Сборка и приёмка | [CMakeLists.txt](CMakeLists.txt), [операторы](tests/operators.cpp), [Validation](tests/validation.py), [приложения](tests/scenarios.py), [права ИИ](tests/development.py), [воспроизведение авторского сеанса](tests/ai_replay.py) |

Пределы события включают 12 000 000 вычислений узлов, 8 000 000 посещений значений при копировании и сравнении, а также отдельные ограничения глубины и объёма. Промежуточное состояние одного вычисления живёт в памяти до завершения события. После остановки можно повторить событие по его позиции. Перенос между Windows и Linux предполагает передачу закрытого образа. [Подробные гарантии и ограничения](ARCHITECTURE.md)
