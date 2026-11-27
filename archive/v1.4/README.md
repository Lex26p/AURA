# AURA V1.4 · вычисления над динамическими данными

В этой версии Warehouse принимает товар с новым текстовым идентификатором, добавляет запись в словарь и может сразу включить товар в заказ. Обработчик заказа проходит по полученному списку строк, проверяет остаток и вычисляет стоимость. Длина списка и идентификаторы появляются во время исполнения. Приложение описано одной моделью B/S/C и исполняется непосредственно из неё.

## Быстрый запуск

Готовый исполняемый файл для Windows x64 находится в [bin/aura.exe](bin/aura.exe). Команды ниже выполняются в PowerShell 7.4 или новее из каталога `C:\Projects\AURA\v1.4`. У каждого примера собственный прогон, закреплённый за ревизией R1.

```powershell
$exe = '.\bin\aura.exe'
$project = Join-Path $env:TEMP ('aura14-' + [guid]::NewGuid())
& $exe $project verify .\demo\warehouse.json
& $exe $project init .\demo\warehouse.json
& $exe $project start warehouse R1
& $exe $project batch warehouse .\demo\orders.json 1
& $exe $project state warehouse
& $exe $project replay warehouse
```

Последний ответ пакета заказов равен **170**. В состоянии доступны заказ и остатки конкретных товаров. `replay` заново исполняет обработчики из R1 и сверяет ответы и состояние с журналом. У товаров и числовой аналитики есть свои готовые серии входов. [Все три демонстрации](demo/README.md)

## Сборка и испытания

Для сборки из исходников нужны Visual Studio Build Tools с инструментами C++ x64 и Windows SDK. Сценарий находит их через `vswhere`. Путь к установке можно задать параметром `-VisualStudioPath`. Готовый PE использует системные библиотеки Windows. Операторы и типы приложений определяет AURA.

```powershell
.\build.ps1
.\test.ps1
.\tests\validation.ps1
.\tests\ai-targets.ps1
.\tests\test-engine.ps1
.\tests\recovery.ps1
.\test-live.ps1
```

Основная приёмка создаёт временный проект, генерирует новые ключи, проверяет восемь критериев и записывает отчёт. `-RecordCount` меняет размер опыта в скрипте. Отдельные проверки покрывают семантику значений, отказы Validation и восстановление при остановке процесса. Последняя команда проверяет копию сохранённого сеанса ИИ. [Фактические результаты](evidence/acceptance.md)

## Где смотреть реализацию

| Область | Файлы |
| --- | --- |
| Значения, канонический формат и типы записей | [value.cpp](value.cpp), [model.hpp](model.hpp), [model.cpp](model.cpp) |
| Операции, вызовы, свёртки и переходы | [execution.cpp](execution.cpp) |
| Структура, типизация, доказательства и сценарный оракул | [validation-static.hpp](validation-static.hpp), [validation.cpp](validation.cpp) |
| Привязка прогона к ревизии, журнал, восстановление | [run.cpp](run.cpp), [store.cpp](store.cpp) |
| AI Development Core, канал сеанса и полномочия владельца | [development.cpp](development.cpp), [channel.cpp](channel.cpp), [main.cpp](main.cpp) |
| Модели и входные данные | [Warehouse](demo/warehouse.json), [шаблон аналитики](demo/analytics-template.json), [контракт C2](demo/analytics-c2.json) |

[Архитектура, формат модели и ограничения](ARCHITECTURE.md) · [Живой цикл создания и изменения алгоритма](evidence/live/results.md)
