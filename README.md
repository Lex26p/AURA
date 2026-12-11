# AURA Core1

## SH3. Нативный индекс определений

Команда `sh aura build PROJECT --output PROGRAM --sh3-index INDEX` передаёт регистрацию типов и функций локального `map.cj1` компоненту на AURA. Для полного воспроизведения под Linux x86-64 выполните `python3 -B tests/core1/sh3_qualification.py` из полного Git checkout. [Контракт индексатора](spec/SH3-Definition-Index.md) · [Акт SH3 и результаты](evidence/self-hosting/SH3_ACCEPTANCE.md)

## SH2. Контрольная передача модуля нативному компоненту

На Linux x86-64 команда `python3 -B tests/core1/sh2_qualification.py` собирает контрольный компонент на Core1 и проверяет передачу локального модуля физической памяти, допуск производителя, публикацию и воспроизводимость. Для исторических сборок нужна полная история Git. [Спецификация и границы доверия](spec/SH2-Module-Boundary.md) · [Акт и команды воспроизведения](evidence/self-hosting/SH2_ACCEPTANCE.md)

## R19. Квалификация системного языка

На Linux x86-64 компилятор поддерживает пользовательские типы с конечными рекурсивными ссылками, независимо поставляемые системные модули Mod/1 и скалярные F32/F64. Архивы квалификации содержат исполняемые ELF, точные исходные данные и квитанции компилятора. На ревизии R19 `e627628` их проверяет команда `python3 -B tests/core1/r19_delivery.py`, включая сверку исходников производителя.

[Отчёт по 58 критериям и восьми клиентам](evidence/core1/R19_ACCEPTANCE.md) · [Манифест сборок](evidence/core1/r19-build-manifest.json)

В O2 измерены затраты полной сборки PMM и адресного изменения Q8. [Результаты и проверки совместимости O2](evidence/optimization/O2_ACCEPTANCE.md)

В O3 возврат поля U64 из однословной Copy-записи записывает значение прямо в результат вызывающей функции. Для Q1 доступны исходный и оптимизированный ELF, проверка происхождения машинных инструкций и парные измерения. [Приёмка O3](evidence/optimization/O3_ACCEPTANCE.md)

В O4 конкурентный Runtime читает буфер через запись, уже проверенную под блокировкой реестра. В отчёте сопоставлены успешные чтения и отказы при устаревшем ID, включая прогоны с одним, двумя и четырьмя workers. [Приёмка O4](evidence/optimization/O4_ACCEPTANCE.md)

В O5 измерены запуск потоков, очередь задач и уведомления на Linux x86-64. На восьми квадратах Q4 один worker дал наименьшую медиану времени. Отдельные измерения полного планировщика R15 и пула R6 показывают, где возникают очереди и пробуждения. [Приёмка O5](evidence/optimization/O5_ACCEPTANCE.md) · [Манифест и контрольные суммы](evidence/optimization/o5-build-manifest.json)

В O6 исследована одна структурная правка Q8 от Inspect до независимого Verify. В Patch машинные диапазоны присоединяются к уже допущенному индексу. Get может вернуть поле операции из проверенного индекса без чтения CJ1. [Измерения и приёмка O6](evidence/optimization/O6_ACCEPTANCE.md) · [Манифест продуктов Q8](evidence/optimization/o6-build-manifest.json)

В O7 опубликована отдельная поставка Q4 для Linux x86-64. Исполняемый файл занимает 928 792 байта, символы для диагностики доступны в полном ELF, принятом R16. Карты GNU ld показывают, какие функции, объекты Runtime и системные библиотеки удерживает штатная сборка. [Отчёт и команды проверки O7](evidence/optimization/O7_ACCEPTANCE.md) · [Архив Q4](evidence/optimization/o7-q4-distribution.zip)

O8 завершил квалификацию блока оптимизации для Linux x86-64 с вердиктом **ACCEPTED WITH LIMITATIONS**. В отчёте приведены результаты сравнения R19 с O7, границы подтверждённого ускорения и команды воспроизведения. [Итоги O8](evidence/optimization/O8_ACCEPTANCE.md) · [Манифест контрольных ELF](evidence/optimization/o8-build-manifest.json)

## R17. Структурное редактирование для ИИ

`aura-ai` принимает JSON-запросы к локальной рабочей области. ИИ может прочитать одно определение, найти его клиентов и изменить операцию по устойчивому ID. Принятая ревизия содержит обычный CJ1, результат компиляции и квитанцию R16.

```sh
echo '{"action":"Init","source":"examples/physical-memory/project.cj1"}' | sh aura-ai --workspace build/ai/pmm
echo '{"action":"Query","relation":"find","kind":"function","name":"mapEarlier"}' | sh aura-ai --workspace build/ai/pmm
```

[Протокол и пример изменения](spec/Core1-R17.md) · [Приёмка R17](evidence/core1/R17_ACCEPTANCE.md)

## R16. Согласованность компилятора

Сборка структурных проектов сохраняет исходные CJ1, типизированные операции, карту их понижения, реальные машинные переходы, объекты и происхождение итогового Linux ELF. Проверить готовую сборку можно отдельной командой.

```sh
sh aura build examples/physical-memory/project.cj1 --output build/core1/r16/pmm
sh aura verify build/core1/r16/pmm --source examples/physical-memory/project.cj1
```

[Границы стадий и условия проверки](spec/Core1-R16.md) · [Результаты пяти системных программ](evidence/core1/R16_ACCEPTANCE.md)

## R15. Конкурентное исполнение

Process & Task Scheduler на AURA распределяет системные задачи между потоками Linux. Число workers и входные данные задаются после сборки. Профиль `execution-model/1` вводит атомарные места, порядки памяти, типизированную передачу владельцев и защищённые области доступа.

```sh
sh aura build examples/process-scheduler/project.cj1 --output build/core1/r15/scheduler
python3 tests/core1/r15_scheduler.py
```

[Модель R15](spec/Core1-R15.md) · [Отчёт о приёмке и команды воспроизведения](evidence/core1/R15_ACCEPTANCE.md) · [Архив ELF](evidence/core1/r15-products.zip)

## R14. Системное программирование

ELF64 Loader на AURA проверяет ELF, разрешает символы, рассчитывает релокации и размещает образ с проверенными правами страниц. Профиль `system-machine/1` также предоставляет границу вызовов SysV AMD64, типизированные указатели на функции и локальные машинные операции.

```sh
sh aura build examples/elf64-loader/project.cj1 --output build/core1/r14/elf64-loader
python3 tests/core1/r14_elf.py
```

[Контракт R14](spec/Core1-R14.md) · [Отчёт и команды воспроизведения](evidence/core1/R14_ACCEPTANCE.md) · [Четыре готовых ELF](evidence/core1/r14-products.zip)

## R13. Время жизни и системные ресурсы

Memory Region Manager создаёт анонимные и файловые отображения Linux, передаёт типизированные представления через функции AURA и сохраняет право завершения при отказе поставщика. Один ELF принимает параметры после компиляции.

```sh
sh aura build examples/memory-regions/project.cj1 --output build/core1/r13/region-manager
python3 tests/core1/r13_manager.py
```

[Модель памяти](spec/Core1-R13.md) · [Отчёт и воспроизведение](evidence/core1/R13_ACCEPTANCE.md) · [Выпуск с ELF](evidence/core1/r13-products.zip)

## R12. Модель данных и виртуальная память

Профиль `data-model/1` даёт записям, массивам и закрытым суммам точное представление в байтах. Функции могут принимать и возвращать владельцев, а `Vec<T>` может хранить другие коллекции и некопируемые записи. На этих типах написан менеджер виртуальной памяти с четырьмя уровнями таблиц. Один ELF принимает конфигурацию физических кадров, права доступа и команды отображения при запуске.

```sh
sh aura build examples/virtual-memory/project.cj1 --output build/core1/r12/vmm
python3 tests/core1/r12_vmm.py
```

[Отчёт и все команды приёмки](evidence/core1/R12_ACCEPTANCE.md) · [Контракт типов](spec/Core1-R12.md) · [Формат запросов к ELF](spec/Core1-R12-VMM.md) · [Готовые ELF и манифесты](evidence/core1/r12-products.zip)

## R11. Менеджер физических страниц

Один Linux x86-64 ELF принимает карту памяти и запросы после сборки. Три модуля AURA нормализуют карту, выделяют непрерывные блоки по алгоритму Buddy, проверяют квитанции владельцев и возвращают свободные страницы соседним блокам своего порядка. Профили испытаний моделируют от 512 КиБ до 32 ГиБ.

```sh
sh aura build examples/physical-memory/project.cj1 --output build/core1/r11/frame-allocator
python3 tests/core1/r11_allocator.py
python3 tests/core1/r11_maps.py
```

[Исходники менеджера](examples/physical-memory/allocator.cj1) · [Пример входа и запуска](evidence/core1/R11_ACCEPTANCE.md#воспроизведение) · [Архив с готовым ELF](evidence/core1/r11-products.zip)

## Core1 R10 на Linux x86-64

R10 расширяет Core1 R9/1 проверяемыми 64-битными размерами, растущими реестрами и типизированной обработкой отказов при выделении и освобождении памяти. Для первого запуска поиска нужны Linux x86-64 и инструменты сборки Core1.

```sh
sh aura build examples/hardening/wideSearch.cj1 --output build/core1/r10/find
python3 -c 'import struct,sys; sys.stdout.buffer.write(struct.pack("<IQ3I", 7, 3, 4, 7, 9))' | build/core1/r10/find | od -An -tu4
```

Ожидаемые слова — `1 1 0 7`. Два средних слова кодируют 64-битный индекс 1. В архиве приёмки находятся исполняемые программы, их CJ1 и материалы компоновки. [Контракт R10](spec/Core1-R10.md) · [Результаты и команды проверок](evidence/core1/R10_ACCEPTANCE.md) · [Архив ELF](evidence/core1/r10-products.zip)

## Архитектурные расширения R9

Core1 R9/1 собирается принятым компилятором R7/1. Обычные функции нового профиля передают составные значения, выполняют циклы по данным и вызывают статически проверенные операции сравнения.

```sh
sh aura build-compiler
sh aura build examples/flow/search.cj1 --output build/core1/r9/find
python3 -c 'import struct,sys; sys.stdout.buffer.write(struct.pack("<5I", 7, 3, 2, 7, 9))' | build/core1/r9/find | od -An -tu4
```

Ожидаемый вывод — `1 1 7`. Искомое значение 7 найдено по индексу 1. [Контракт функций и формат ввода](spec/Core1-R9.md)

Клиент контейнера проверяет неудачную вставку, отказ при частичном построении и перенос ресурса внутри составного значения. Клиент библиотеки получает обобщённый поиск и контейнер из локально установленных пакетов. Оба испытания можно повторить после сборки компилятора.

```sh
python3 tests/core1/ownership_contracts.py
python3 tests/core1/module_delivery.py
```

Команды установки пакетов и явного обновления приведены в [спецификации поставки](spec/library-modules.md). По каждому критерию R9 опубликованы результаты запусков и идентичности ELF. [Отчёт R9](evidence/core1/R9_ACCEPTANCE.md) · [Архив компилятора, клиентов и библиотек](evidence/core1/r9-products.zip)

## Системное программирование в R7

Core1 компилирует программы с явными unsafe-блоками, типизированными сырыми указателями, внешним C ABI и Linux-вызовами. Для контрактов драйверов предусмотрены тестовые MMIO, DMA и доставка прерываний в процессе Linux x86-64.

```sh
sh aura build-compiler
sh aura build examples/system/rawPointer.cj1 --output build/core1/r7/demo
build/core1/r7/demo
echo "$?"
```

Ожидаемый код `2` подтверждает два наблюдения. Программа прочитала начальное значение через указатель и увидела запись через второй указатель, восстановленный из адреса и права на тот же регион. [Примеры](examples/system) · [Отчёт R7 и команды воспроизведения](evidence/core1/R7_ACCEPTANCE.md)

## Конкурентное исполнение в R6

Группа задач собирает результаты в порядке регистрации и возвращает права на ресурсы после очистки. В примере `resume` первая задача ждёт события. Даже при одном рабочем потоке вторая успевает завершиться, после чего родитель возобновляет первую. Ожидаемый код выхода — `14`.

```sh
sh aura build-compiler
sh aura build examples/concurrency/resume.cj1 --output build/core1/r6/demo
AURA_WORKERS=1 build/core1/r6/demo
echo "$?"
```

Для сборки конкурентных приложений нужны Linux x86-64, инструменты принятой цепочки, заголовки pthread и статические libc/CRT для системного `cc`. Для проверки этих примеров текущим компилятором используется `python3 tests/core1/concurrency_contracts.py --compiler build/core1/r7/compiler/core1c`. [Примеры CJ1](examples/concurrency) · [Приёмка R6](evidence/core1/R6_ACCEPTANCE.md)

## Основа профиля

В этом дереве разрабатывается профиль **Core1/1**. Его первое расширение — закрытые суммы с типизированной нагрузкой, передачей значения между модулями и проверкой всех ветвей разбора. Принятый Core0 RC1 сохранён вместе с историей и средствами воспроизведения. [Контракт Core1](spec/Core1.md) · [Отчёт приёмки R2](evidence/core1/R2_ACCEPTANCE.md)

## Динамическая память в R5

Расширение `allocation/1` добавляет владеющий `Buf<T>` для U8 и U32. Приложение выбирает Linux Heap, Fixed Pool или Arena. Рост буфера возвращает типизированный результат. При отказе программа может продолжить работу с прежними данными и владельцем. В [примере rollback](examples/allocation/rollback.cj1) квота поставщика не позволяет получить новый блок. Программа проверяет прежние длину, вместимость, идентичность и значение, затем дописывает ещё один элемент.

```sh
unzip -o evidence/core1/r5-products.zip 'compiler/*' -d build/core1/accepted-r5
./aura build examples/allocation/rollback.cj1 --output build/core1/r5/demo
build/core1/r5/demo
echo "$?"
python3 -B tests/core1/allocation_contracts.py --compiler build/core1/accepted-r5/compiler/core1c --case rollback
```

Ожидаемый код примера — `8`. Остальные программы показывают повторное использование слота, сброс арены, изменение через срез и обобщённые функции над буферами. [Примеры](examples/allocation) · [Контракт памяти](spec/Core1.md#динамическая-память-allocation1) · [Сборка и приёмка R5](evidence/core1/R5_ACCEPTANCE.md)

## Безопасные срезы в R4

Расширение `slices/1` позволяет передать функции участок локального массива U8 или U32. В [сквозном примере](examples/slices.cj1) два читателя видят одни данные, а после разделения изменяемого среза каждая половина получает своё право записи. Когда оба займа завершены, владелец читает изменения из исходного массива. [Контракт и операции](spec/Core1.md#локальные-срезы-slices1) · [Приёмка R4](evidence/core1/R4_ACCEPTANCE.md)

```sh
./aura build-compiler
./aura build examples/slices.cj1 --output build/core1/r4/demo
build/core1/r4/demo
echo "$?"
unzip -o evidence/core1/r4-products.zip 'compiler/*' -d build/core1/accepted-r4
python3 -B tests/core1/slices_contracts.py --compiler build/core1/accepted-r4/compiler/core1c
```

Программа возвращает `8`. Для исторической приёмки R4 укажите её компилятор из пакета R4 через `--compiler`. Команды рассчитаны на Linux x86-64 с инструментами архивной цепочки. Для запуска собранных примеров можно использовать [пакет ELF и IR](evidence/core1/r4-products.zip). Вложенный `SHA256SUMS` проверяется командой `sha256sum -c SHA256SUMS` из каталога распаковки.

## Обобщения в R3

Компилятор **R3/1** читает проекты Core1/1 с отдельно запрошенной возможностью `generics/1`. В основном примере функции из модуля `lib` работают как с U8, так и с U32. Компилятор проверяет абстрактное тело до создания экземпляров, разрешает номинальное ограничение Copy и передаёт конкретные функции существующему Backend. [Пример](examples/generics.cj1) · [Приёмка R3](evidence/core1/R3_ACCEPTANCE.md)

```sh
./aura build-compiler
./aura build examples/generics.cj1 --output build/core1/r3/example
build/core1/r3/example
echo "$?"
./aura build examples/generic-nesting.cj1 --output build/core1/r3/nested
build/core1/r3/nested
echo "$?"
```

Первый пример возвращает `43`, второй — `17`. Рядом с ELF сохраняется Build Manifest. В `example.build/instances.json` находятся конкретные типовые аргументы, выбранные свидетельства, зависимости и ключи машинных экземпляров. Сборка требует того же Linux-окружения, что и R2.

## Сборка примера закрытых сумм

Проверенное окружение — Linux x86-64 в WSL2 Ubuntu 26.04. Для сборки нужны Python 3 с `hashlib.file_digest`, системный `cc`, инструменты GNU binutils и LLVM из окружения W8.10, а также `bwrap` с доступными пользовательскими пространствами имён и временным overlay. Инструменты архивной цепочки идентифицируются по версиям и хешам. [Окружение и восстановление](evidence/core1/archive-recovery.md)

```sh
./aura inspect examples/lookup.cj1
./aura build examples/lookup.cj1 --output build/core1/lookup
build/core1/lookup
echo "$?"
```

Ожидаемый результат последней команды — `41`. Программа выводит результат кодом процесса. Рядом с ELF находятся `lookup.manifest.json` и `lookup.build/` с SIR, OIR, MIR, ассемблером и квитанциями. Подготовленные ELF программы и компилятора вместе с этими материалами доступны в [пакете приёмки](evidence/core1/products.zip).

```sh
./aura build fixtures/core1/missing-arm.cj1 --output build/core1/rejected
python3 -B tests/core1_contracts.py --compiler build/core1/r5/compiler/core1c
python3 -B tests/core1/native_frame.py --compiler build/core1/r5/compiler/core1c
python3 -B tools/core0_verify.py --recover
```

Первая команда должна завершиться кодом 1 с диагностикой `NonExhaustiveMatch`. Следующие команды проверяют пары входов, границы нативного компилятора и восстановление архивного проекта соответственно. [Матрица ожидаемых результатов](fixtures/core1/cases.json) · [Фактические результаты CLI](evidence/core1/contracts.json)

## Организация проекта

| Каталог | Содержимое |
|---|---|
| [spec](spec/Core1.md), [schemas](schemas/core1.json), [catalog](catalog), [manifests](manifests/core1-profile.json) | Контракт Core1, схема документа, версии типов, операций, результатов и профиль проекта |
| [native/core1-compiler](native/core1-compiler/README.md) | Исходный проект семантического ядра на Core0, Linux-транспорт, читатель и передача принятого плана существующему Backend |
| [examples](examples/lookup.cj1), [fixtures](fixtures/core1), [tests](tests) | Программа, отрицательные входы и воспроизводимые проверки |
| [tools](tools), [evidence/core1](evidence/core1/R2_ACCEPTANCE.md) | Вход в архивную цепочку, проверка её целостности, манифесты и результаты R2 |
| [research](research/README.md) | Архитектурное исследование R1 с привязками к соответствующей ревизии Core0 |
| [archive/core0-rc1](archive/core0-rc1/README.md) | Спецификации, исходники, проверяющие инструменты, стадии Bootstrap и принятые артефакты Core0 |

Текущая цепочка — **Core0 Stage 2 → компилятор Core1 R5/1 → программа Core1/1**. Stage 2 отдельно компилирует проверку конкретных значений, обобщений, заимствований и владения выделениями. У программ с `allocation/1` в итоговый ELF дополнительно входит платформенный модуль Runtime. Версии инструментов, объектные модули и результаты проверки конечного образа записываются в Build Manifest.
