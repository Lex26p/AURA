# AURA W1 · Приёмка Canonical Frontend

**26 ноября 2026 года. Технический вердикт — Accepted. Можно переходить к W2 — Type System & SIR.** Проверяющий прогон прошёл все 18 обязательных критериев. Публичный CLI открывает типизированный структурный вход, устанавливает его идентичность, разрешает ссылки и экспортирует полную закреплённую модель.

[Инструкция запуска и контракт W2](w1/README.md) · [Фактический протокол](w1/acceptance.json) · [Новый трёхмодульный пример](w1/example.cj1)

## Исходная точка и изменения

Перед реализацией проверены переданный владельцем SHA-256 манифеста **sha256:038c22fcf16d3d2b4e3bb29b6d963d071a28775019beb2e344370fec4aaf3686** и все 42 перечисленных файлов. Перед оформлением этого отчёта они сверены повторно. Регрессионная команда W0 с официальным --trusted-baseline завершилась с кодом 0, все 12 групп получили Accepted. Повторно использованы схемы Draft 2020-12, реестры, декодер/каноническая нормализация CJ1, хеширование и адаптер native.py. Статический проверяющий набор W0 продолжает исполнять собственные числовые эталоны.

Код W1 размещён в отдельном каталоге. Все прежние схемы, эталоны и фикстуры сохранили утверждённые байты. Официальное решение владельца содержится во входном задании W1. Исторический отчёт W0 сохранён в первоначальном виде.

| Файл | Ответственность |
|---|---|
| [wire.py](w1/wire.py) | Проверка W0 baseline, ограничение входа до разбора, строгий декодер CJ1, закрытые схемы и контекст диагностик. |
| [input.py](w1/input.py) | Чтение с ограничением байтов, pin HEAD или отделённой ревизии, проверка логических и физических хешей, проверенный импорт B0, выборка внешних locks. |
| [resolve.py](w1/resolve.py) | Пространства идентичности, реестр живых деклараций, владельцы, видимость, привязки и проверка публичной проекции. Итеративное построение порядка графа Mod/1. |
| [references.py](w1/references.py) | Разрешение типовых, региональных, полевых, вариантных, блочных и локальных ссылок, операндов и терминаторов по каталогу. |
| [frontend.py](w1/frontend.py) и [aura.py](w1/aura.py) | Публичный API, неизменяемый результат, проекция интерфейса и CLI check/inspect/resolve/export. |
| [testdata.py](w1/testdata.py) и [accept.py](w1/accept.py) | Создание новых входов, публикация R1/R2 во временном хранилище, положительные/отрицательные испытания, независимые процессы и измерение. |
| [README.md](w1/README.md), [example.cj1](w1/example.cj1), [acceptance.json](w1/acceptance.json) | Контракт входа и результата, воспроизводимый пример, исходные измерения и вердикты. |

## Запуск и измерения

Итоговый прогон выполнен в **Ubuntu 26.04.1 LTS**, **x86_64**, ядро **6.18.40.1-microsoft-standard-WSL2**, Python **3.14.4**. Команда из корня проекта — **python3 -B w1/accept.py --report w1/acceptance.json**. Фактический код возврата — **0**.

Пройдено **61 из 61** сценариев. Из них 17 положительных, 41 отрицательных с ожидаемым кодом, 2 сценария закрепления и детерминированности и 1 группа повторного использования утверждённых мутаций W0. Все отрицательные сценарии проверяли соответствие вложенной диагностики схеме W0. Время испытаний с запуском дочерних процессов — **15.277 с**.

Отдельный чистый процесс открыл **4** локальных пакета размером **10910 байт** суммарно за **0.04884 с**. Максимальный RSS процесса измерения — **50172 КиБ**, включая интерпретатор и библиотеки. Отсчёт времени загрузки исключает запуск Python и подготовку пакетов. Значения характеризуют этот малый корпус в указанной среде.

## Закрепление и воспроизводимость

В D02 процесс захватил R1 поколения 7. Затем опубликована R2 поколения 8. Только после публикации началось чтение модулей старого pin. Первый результат содержал константу 1, а новый запуск по HEAD увидел 2. Полный набор пакетов первого результата побайтно соответствует отделённому входу R1 после канонической сериализации. Удаление старого объекта после смены HEAD даёт MissingObject, подстановка объекта R2 по старому адресу даёт Integrity.

- R1 — sha256:51e9fade70f5a80ce0f537f896c0e55f76b97684698698aca85a534741280f4f.
- R2 — sha256:4c9d48ad78491e5c1a0f0af5b8c3167dab6f3c564d42ea53738d9e8e9d306402.
- D01 — два отдельных процесса Python с разными PYTHONHASHSEED прочитали два хранилища с разным порядком создания файлов. Побайтно совпавший экспорт имеет sha256:b590a8509d9d2e93b6cc09c6151e11bd1e758dbb15dad7faf8e0f824c6119b30.
- В P09 канонический Package W0 и исходный типизированный манифест B0 дали одинаковые полные байты экспорта.
- В B01 использовано 17 исходных мутаций канонических программ W0. Для проверок, относящихся к W2, интерфейс заново закреплён, чтобы отделить структурную проверку от устаревшего InterfaceHash. Фактический результат каждой мутации записан в протоколе.

## Вердикт по каждому критерию задания

| № | Обязательство | Вердикт | Проверки |
|---|---|---|---|
| 1 | Официальный baseline W0 | **Accepted** | baseline |
| 2 | Компоненты Frontend | **Accepted** | P01, P03, P07, P08, N01, N04, N10 |
| 3 | Строгий CJ1 | **Accepted** | N02, N17, N21, N22, N23, N24, N37, N40, N41 |
| 4 | Схемы Core0 | **Accepted** | P06, P12, N13, N14, N31, N36, B01 |
| 5 | Разрешение идентичности | **Accepted** | P04, P05, N01, N07, N28, N32 |
| 6 | Обязательные ссылки | **Accepted** | P13, N06, N09, N10, N27, N29, N33, N35, N39 |
| 7 | Mod/1 | **Accepted** | P02, P03, P13, N08, N11, N12, N25, N26 |
| 8 | Отказ Mod/2 | **Accepted** | N15 |
| 9 | Исторический вход | **Accepted** | N16 |
| 10 | Эквивалентность двух входов | **Accepted** | P08, P09 |
| 11 | Детерминированный граф | **Accepted** | P06, D01 |
| 12 | Закрепление снимка | **Accepted** | P07, N03, N04, N18, N19, N20, N38, D02 |
| 13 | Положительные сценарии | **Accepted** | P01, P02, P03, P04, P05, P06, P07, P08, P09, P10, P11, P12, P13, P14, P15, P16, P17 |
| 14 | Отрицательные сценарии | **Accepted** | N01, N02, N03, N04, N05, N06, N07, N08, N09, N10, N11, N12, N13, N14, N15, N16, N17, N18, N19, N20, N21, N22, N23, N24, N25, N26, N27, N28, N29, N30, N31, N32, N33, N34, N35, N36, N37, N38, N39, N40, N41 |
| 15 | Контекстная диагностика | **Accepted** | N01, N14, P16, B01 |
| 16 | Публичный CLI | **Accepted** | P11, P15, P16 |
| 17 | Передача в W2 | **Accepted** | P11, P14, P17 |
| 18 | Независимые чистые запуски | **Accepted** | P10, D01 |

## Сценарии

| ID | Положительное испытание | Вердикт |
|---|---|---|
| P01 | load canonical program | Accepted |
| P02 | math and app | Accepted |
| P03 | direct import route | Accepted |
| P04 | public definition | Accepted |
| P05 | rename preserves DefID | Accepted |
| P06 | new project, stable graph and declaration order | Accepted |
| P07 | capture revision/root/generation | Accepted |
| P08 | native034 adapter | Accepted |
| P09 | two input formats byte-identical | Accepted |
| P10 | repeat detached load | Accepted |
| P11 | CLI export | Accepted |
| P12 | two further W0 models and five new revisions | Accepted |
| P13 | external lock closure | Accepted |
| P14 | immutable result for W2 | Accepted |
| P15 | only pinned interface bytes needed for projection query | Accepted |
| P16 | all CLI actions and structured CLI failure | Accepted |
| P17 | W2 type compatibility stays deferred | Accepted |

| ID | Отрицательный вход | Полученный код |
|---|---|---|
| N01 | duplicate NodeID | DuplicateID |
| N02 | duplicate CJ1 key | DuplicateKey |
| N03 | missing pinned module | MissingObject |
| N04 | wrong SnapshotRoot | InvalidSnapshot |
| N05 | wrong artifact digest | Integrity |
| N06 | missing provider ModuleID | MissingTarget |
| N07 | missing export DefID | MissingTarget |
| N08 | private export | PrivateAccess |
| N09 | call without declared import | MissingImport |
| N10 | call resolves to record | InvalidReference |
| N11 | import dependency cycle | ModuleCycle |
| N12 | ownership cycle | InvalidOwnershipTree |
| N13 | unknown schema version | UnsupportedSchema |
| N14 | unknown opcode | UnknownRequiredOp |
| N15 | Mod/2 rejected | UnsupportedProfile |
| N16 | untyped frontend034 historical only | HistoricalOnly |
| N17 | CJ1 nesting limit | ResourceLimit |
| N18 | new HEAD cannot impersonate requested R1 | SnapshotChanged |
| N19 | pinned module changed after pin | Integrity |
| N20 | object from R2 placed under R1 key | Integrity |
| N21 | noncanonical whitespace | InvalidCJ1 |
| N22 | invalid UTF-8 | InvalidCJ1 |
| N23 | invalid integer lexical form | InvalidCJ1 |
| N24 | isolated Unicode surrogate | InvalidCJ1 |
| N25 | closed export slot | ClosedExport |
| N26 | consumer pinned wrong interface | ContractMismatch |
| N27 | foreign node from another function | MissingTarget |
| N28 | incorrect field owner | BadField |
| N29 | unknown region in effect | MissingTarget |
| N30 | opcode version | UnknownRequiredOp |
| N31 | terminator used as instruction | BadTerminator |
| N32 | tombstone in active closure | InvalidSnapshot |
| N33 | external slot differs from lock | ContractMismatch |
| N34 | independent detached revision required | InvalidManifest |
| N35 | missing BlockID | BadTarget |
| N36 | invalid node output slot | Schema |
| N37 | oversized file rejected before reading contents | ResourceLimit |
| N38 | missing pinned data cannot fall back to newer HEAD | MissingObject |
| N39 | transitive projection cannot open private nominal | PrivateAccess |
| N40 | collection cardinality before materialization | ResourceLimit |
| N41 | oversized ASCII key before schema handling | ResourceLimit |

Полный протокол содержит длительность, норму, идентификаторы и путь при отказе, результаты D01/D02 и наблюдения по B01.

## Ограничения и передача в W2

Невыполненных обязательных критериев W1 по итоговому прогону нет. Тестировались локальное хранилище и переносимый формат на заявленной Ubuntu. Потребитель W2 получает все записи замыкания внутри результата и может продолжить работу после смены HEAD. Срок физического хранения объектов задаёт владелец хранилища; потеря закреплённого объекта приводит к диагностике.

Первичная полная проверка монолитного модуля требует прочитать его тело, поскольку оно входит в ContentHash W0. Для повторного запроса одного опубликованного интерфейса предусмотрено чтение отдельной проверяемой проекции по InterfaceHash. Транспортный HEAD и значение поколения 0 для отделённого пакета относятся к W1. Исторический frontend.py сохраняет статус HistoricalOnly. Права на всех путях, доминирование, совместимость типов, полная семантика эффектов и построение SIR относятся к W2.

## Идентичность проверенной реализации

| Исходник W1 | SHA-256 точных байтов |
|---|---|
| __init__.py | 29882e3ec90b1f7b69120452feeb36ad347a9024973a2bf4b0ab4646c46d1a29 |
| accept.py | e5d2f92638506af0237589c7af56318c591114b2002d0116ca29b75dce9d2ccb |
| aura.py | 7b6f21c0a626ba81169919e45e99cc8003efc1698167882c336d7e080d9d6f8b |
| frontend.py | 786eda3edbf34f11c4a3d6e25a69aee2b53e30f41119736ca56603940923058e |
| input.py | aa92b96ba23ccdb7399fdb56fcc5991e291173723922f8aee9317f265c95fac2 |
| references.py | 4932ae8febd406cec281460da76972de151b07ff8a1fdc9642a5475bdf9acdc6 |
| resolve.py | 6be7b02f8d7d7194ad647bebadfb94cafe381940798801028d54bff615a06943 |
| testdata.py | bc8d7a9b90427b9780234d2c451366c000c38bcf5820dea1d6fe27b56228cf38 |
| wire.py | 2b945db49db3deb325db29294763ab7d652273f3c107108215fad8ca6914a116 |

SHA-256 фактического протокола — 34f9e62480f55bb2937482083f326bcdbd0c641614f14eec922e15df7dcd32a5.
