# AURA W2 · Приёмка типовой системы и Semantic IR

**Accepted.** 104 из 104 сценариев прошли, все 24 критерия W2 получили Accepted. Итоговый запуск занял 60.653 с. Дата — 26 ноября 2026 г. Среда — Ubuntu 26.04.1 LTS, WSL2 x86-64, Python 3.14.4. Идентификатор платформы из процесса: `Linux-6.18.40.1-microsoft-standard-WSL2-x86_64-with-glibc2.43`.

Из закреплённой программы W1 компилятор строит типизированный граф SIR/1. К происхождению каждого узла привязаны суждения о типах, эффектах и состоянии памяти. Публичный API выдаёт артефакт после независимой валидации. [Инструкция и формат передачи](w2/README.md) · [Протокол в JSON](w2/tests/results.json).

## Вход и воспроизведение

Проверены утверждённый манифест W0 `sha256:038c22fcf16d3d2b4e3bb29b6d963d071a28775019beb2e344370fec4aaf3686`, точные байты 42 файлов и девяти модулей W1 из [W1_ACCEPTANCE.md](W1_ACCEPTANCE.md). До итогового запуска отдельно повторены штатные приёмки W0 (12 групп) и W1 (61 сценарий), обе завершились с кодом 0. Реализация использует публичный результат W1 и поставляемые им правила загрузки, идентичности, ограничения, каталоги и формат диагностики.

Нормативная база — Language Architecture 1.0, исследования №025–029, №032, №033, №035 и зафиксированные артефакты W0/W1. Снимок внешнего поставщика берётся из замыкания W1. Изменение HEAD поставщика после закрепления проверено отдельным сценарием.

Команды запускаются из корня AURA в Ubuntu. Отдельный путь для нового протокола позволяет сравнить его с сохранёнными результатами.

```sh
python3 -B w2/tests/accept.py --report /tmp/aura-w2-results.json
R=sha256:fda2e7be98e9307f195f5f66ee2d6637fc87c950021398e4136dae79471d3dea
python3 -B w2/aura.py sir build w2/examples/relay.cj1 --revision "$R" > /tmp/relay.sir
python3 -B w2/aura.py sir validate /tmp/relay.sir --source w2/examples/relay.cj1 --revision "$R"
```

## Реализация и состав изменений

| Файлы | Ответственность |
|---|---|
| [typing_core.py](w2/typing_core.py), [numeric.py](w2/numeric.py) | Разрешают номинальные определения и раскладки, типизируют аргументы, результаты, рёбра и каждую зарегистрированную операцию. Числовое ядро явно проверяет промежуточные значения. |
| [flow.py](w2/flow.py) | Строит граф и непосредственные доминаторы, проверяет порядок определения и использования, включая операнды переходов. |
| [memory.py](w2/memory.py) | Анализирует состояния на рёбрах до неподвижной точки, перемещение, займы, время жизни и частичную инициализацию. Сохраняет связи чтений с возможными предшествующими записями. |
| [effects.py](w2/effects.py) | Выводит прямые и транзитивные эффекты, ошибки и аварийные остановки в порядке зависимостей функций. Проверяет объявленные верхние границы. |
| [semantic.py](w2/semantic.py), [artifact.py](w2/artifact.py), [__init__.py](w2/__init__.py) | Принимают закреплённый результат W1, объединяют суждения в SIR, фиксируют происхождение и упаковывают неизменяемый результат. |
| [validator.py](w2/validator.py), [certificates.py](w2/certificates.py) | Восстанавливают ожидаемые сведения по закреплённому входу. Отдельно проверяют структуру, происхождение, сертификаты памяти и сводки. |
| [aura.py](w2/aura.py), [README.md](w2/README.md) | CLI для проверки, просмотра отдельных выводов, экспорта, построения и независимой проверки сохранённого SIR. |
| [accept.py](w2/tests/accept.py), [assertions.py](w2/tests/assertions.py), [extended.py](w2/tests/extended.py), [programs.py](w2/tests/programs.py) | Матрица требований, сопоставление с эталонами W0, повреждение артефактов и генерация программ. |
| [Протокол](w2/tests/results.json), [примеры](w2/examples), этот отчёт | Входные пакеты, проверенный пример SIR и измерения. |

## Что установили испытания

- **Типы.** Девять семейств Core0 и 47 из 47 зарегистрированных OpID прошли через общий анализатор. Типы двух записей с одинаковой раскладкой и разными идентификаторами расходятся при проверке аргумента. Проверены также поля, элементы массивов, тип условия, значение возврата и аргументы перехода.
- **Числа.** Для всех 256 входов U8 значения и места первой ошибки в `2*n−1` совпали с зафиксированным эталоном W0. При 0 ошибка Underflow возникает на вычитании, при 127 получается 253, при 128 ошибка Overflow возникает уже на умножении. Проверены 13 векторов границ U32 и преобразований, включая сужение 255 и 256. Ошибки вычисления являются наблюдаемыми исходами Result.
- **Владение.** После перемещения по одному из путей вычислительный узел, повторно использующий значение, отклонён. Проверены повторное перемещение, обратное ребро цикла, передача параметров блока и несколько выходов.
- **Заимствования.** Совместные read-заёмы допустимы. Конфликтующие записи, преждевременное завершение родительского займа и использование истёкшего займа дают диагностику. Для двух чтений одной ячейки по разные стороны записи проверены различные зависимости от записей.
- **Инициализация.** Отслеживаются диапазоны полей и элементов, успешный и ошибочный выход обращения к массиву, ветвления и возможность нулевого числа итераций. Вызов функции, только записывающей по write-Ref, допустим для свежей ячейки. Если до первой записи вызываемая функция берёт read-заём, проверка требует инициализацию на входе, в том числе при пустом контракте эффектов. Верхняя граница Write не даёт гарантии инициализации после вызова.
- **Эффекты.** В relay операции над регионом storage выводят Read и Write, при двух вызовах регионы подставляются как middle и output. В корпус включены функция только с чтением, недостающий эффект, внешняя запись, ошибка и завершение лабораторного порта. У каждого узла и функции сохраняются собственные сведения.
- **Управляющий поток.** Проверены параметры на рёбрах, доминирование, недостижимые блоки, несколько выходов, циклы с заимствованием и перемещением. Путь стека из восьми явных мест по 1 МиБ допустим, девятое превышает предел профиля.
- **SIR и проверка.** Подмены операнда, типа, эффекта, займа, исходного узла, корня и ревизии, цепочки состояний и множества входов блока отклонены, включая варианты с заново рассчитанным SIRHash. Проверенная сериализация совпала побайтово между независимыми процессами при PYTHONHASHSEED 0, 31 и 271. Без закреплённого источника валидатор возвращает Unknown/InvalidEvidence; при исчерпании бюджета — Unknown/ResourceLimit.

## Критерии приёмки

В последнем столбце указаны один-два идентификатора для воспроизведения. Полная связь каждого критерия со всеми его сценариями находится в поле `criteria[].cases` протокола.

| № | Критерий | Вердикт | Проверки |
|---:|---|---|---|
| 1 | Разрешение всех семейств Core0 | Accepted | `registered-op-coverage`, `example-branch` |
| 2 | Номинальная идентичность | Accepted | `nominal-same-layout-invalid-argument` |
| 3 | Типизация зарегистрированных операций | Accepted | `registered-op-coverage` |
| 4 | Отклонение недопустимых типов | Accepted | `invalid-conversion`, `type-mismatch-numeric-width` |
| 5 | Аргументы и результаты | Accepted | `invalid-return`, `generated-programs` |
| 6 | Проверяемая арифметика №035 | Accepted | `piecewise-and-boundaries` |
| 7 | Сохранение первой ошибки | Accepted | `piecewise-and-boundaries` |
| 8 | Владение на достижимых путях | Accepted | `move-one-branch`, `array-success-initializes-element` |
| 9 | Заимствования на достижимых путях | Accepted | `loan-backedge`, `store-only-callee-on-uninitialized-local` |
| 10 | Определённая инициализация | Accepted | `borrow-read-precondition-on-fresh-local`, `store-only-callee-on-uninitialized-local` |
| 11 | Распространение эффектов вызова | Accepted | `effect-and-call-facts`, `locked-external-project-after-head-change` |
| 12 | Read и Write чужого региона | Accepted | `missing-read`, `store-only-callee-on-uninitialized-local` |
| 13 | Соблюдение контракта эффектов | Accepted | `missing-transitive-write`, `effect-and-call-facts` |
| 14 | Управляющий поток | Accepted | `non-dominating-value`, `duplicate-write-capabilities-on-edge` |
| 15 | Автоматическое построение SIR | Accepted | `example-relay`, `example-branch` |
| 16 | Полнота семантических сведений | Accepted | `different-reads-after-write`, `store-only-callee-on-uninitialized-local` |
| 17 | Независимая проверка | Accepted | `tamper-proof-state-chain`, `locked-external-project-after-head-change` |
| 18 | Происхождение узлов | Accepted | `tamper-origin`, `locked-external-project-after-head-change` |
| 19 | Детерминизм | Accepted | `CLI-and-separate-processes`, `CLI-rejection-and-unknown-exit-codes` |
| 20 | Положительные сценарии | Accepted | `generated-programs`, `store-only-callee-on-uninitialized-local` |
| 21 | Отрицательные сценарии | Accepted | `expired-reference`, `borrow-read-precondition-on-fresh-local` |
| 22 | Новые программы | Accepted | `generated-programs`, `locked-external-project-after-head-change` |
| 23 | Передача семантических сведений в W3 | Accepted | `immutable-handoff`, `locked-external-project-after-head-change` |
| 24 | Целостность W0 и W1 | Accepted | `sealed-hashes` |

## Новые программы

Каждый из десяти переносимых CJ1-пакетов прошёл общий W1, построение SIR и отдельную проверку. Генератор дополнительно создал пять различных ревизий, варьируя значения, идентификаторы и порядок объявлений. Также проверены три закреплённые программы W0.

| Пакет | Проверяемое сочетание | Функции | Исходные узлы | Байт SIR |
|---|---|---:|---:|---:|
| [branch](w2/examples/branch.cj1) | Слияние после инициализации в ветвях | 1 | 8 | 10544 |
| [ownership](w2/examples/ownership.cj1) | Передача владения и чтение значения | 2 | 5 | 6992 |
| [borrows](w2/examples/borrows.cj1) | Совместные и вложенные займы | 1 | 8 | 10755 |
| [fields](w2/examples/fields.cj1) | Номинальная запись и работа с полями | 2 | 10 | 14442 |
| [bounds](w2/examples/bounds.cj1) | Массив и Result при выходе за границу | 1 | 7 | 10369 |
| [relay](w2/examples/relay.cj1) | Межмодульный вызов и два переименования региона | 3 | 8 | 15242 |
| [reborrow-call](w2/examples/reborrow-call.cj1) | Передача займа при вызове | 2 | 8 | 11409 |
| [enum](w2/examples/enum.cj1) | Номинальное перечисление и разбор вариантов | 1 | 6 | 8540 |
| [numeric](w2/examples/numeric.cj1) | Операции двух числовых разрядностей | 31 | 58 | 83112 |
| [ports](w2/examples/ports.cj1) | Внешние эффекты и ошибки | 1 | 5 | 6131 |

[Готовый SIR relay](w2/examples/relay.sir) проверен отдельным процессом командой `sir validate`. Исходная ревизия — `sha256:fda2e7be98e9307f195f5f66ee2d6637fc87c950021398e4136dae79471d3dea`. Корень — `sha256:c4efc832f5044b52fad485095b5958630f765e12c775451eeb46b818eb93533f`. SIRHash — `sha256:a2eb7a65e38b4087ca461184be0b6b6effcdb19c05bb092689fd33403f03f262`.

## Рост корпуса

Время в мс для одного запуска каждого размера на указанной машине. Средний столбец времени включает проверку при построении; последний показывает ещё один самостоятельный вызов валидатора.

| Функции | Блоки | Байт SIR | W1, мс | W2 с проверкой, мс | Отдельная проверка, мс |
|---:|---:|---:|---:|---:|---:|
| 2 | 6 | 8772 | 28.398 | 12.991 | 8.523 |
| 4 | 20 | 24822 | 117.431 | 48.381 | 22.055 |
| 8 | 72 | 81738 | 221.408 | 110.825 | 66.877 |

Полный прогон включает подготовку временных хранилищ и запуск отдельных процессов CLI. Замеры характеризуют только эти входы и среду.

## Результаты всех сценариев

Состав матрицы: 1 × integration, 73 × negative, 30 × positive. Accepted в этом разделе означает совпадение наблюдения с ожидаемым результатом испытания. В отрицательных сценариях таким наблюдением служит зафиксированная диагностика или вердикт Unknown.

| Сценарий | Раздел задания | Результат испытания |
|---|---|---|
| `sealed-hashes` | 2 | Accepted |
| `store-only-callee-on-uninitialized-local` | 17.2/17.3/17.5 | Accepted |
| `borrow-read-precondition-on-initialized-field` | 17.2/17.3/17.5 | Accepted |
| `borrow-read-precondition-on-fresh-local` | 17.2/17.3 | Accepted |
| `write-upper-bound-does-not-prove-initialization` | 17.2/17.5 | Accepted |
| `duplicate-write-capabilities-on-edge` | 17.3/17.4 | Accepted |
| `stack-path-exact-limit` | 17.7/19 | Accepted |
| `stack-path-over-limit` | 17.7/19 | Accepted |
| `array-success-initializes-element` | 17.2/17.4 | Accepted |
| `array-bounds-leaves-element-uninitialized` | 17.2/17.4 | Accepted |
| `expired-alias-after-reborrow` | 17.3 | Accepted |
| `zero-iteration-loop-uninitialized` | 17.4 | Accepted |
| `different-reads-after-write` | 17.3/17.5 | Accepted |
| `locked-external-project-after-head-change` | 17.5/17.7 | Accepted |
| `rehashed-artifact-and-forged-W1-handle` | 17.7/18 | Accepted |
| `tamper-proof-edge` | 17.7/18 | Accepted |
| `tamper-proof-state-value` | 17.7/18 | Accepted |
| `tamper-proof-missing-incoming` | 17.7/18 | Accepted |
| `tamper-proof-state-chain` | 17.7/18 | Accepted |
| `CLI-rejection-and-unknown-exit-codes` | 15/17.7 | Accepted |
| `example-branch` | 17.8 | Accepted |
| `example-ownership` | 17.8 | Accepted |
| `example-borrows` | 17.8 | Accepted |
| `example-fields` | 17.8 | Accepted |
| `example-bounds` | 17.8 | Accepted |
| `example-relay` | 17.8 | Accepted |
| `example-reborrow-call` | 17.8 | Accepted |
| `example-enum` | 17.8 | Accepted |
| `example-numeric` | 17.8 | Accepted |
| `example-ports` | 17.8 | Accepted |
| `registered-op-coverage` | 17.1/17.7 | Accepted |
| `generated-programs` | 17.8 | Accepted |
| `accepted-W0-programs` | 2/17.7 | Accepted |
| `effect-and-call-facts` | 17.5/17.7 | Accepted |
| `piecewise-and-boundaries` | 17.6 | Accepted |
| `immutable-handoff` | 14/17.7 | Accepted |
| `multiple-shared-loans-and-reborrow` | 17.2/17.3/17.4 | Accepted |
| `loan-loop` | 17.2/17.3/17.4 | Accepted |
| `several-exits` | 17.2/17.3/17.4 | Accepted |
| `local-loan-scope-exit` | 17.2/17.3/17.4 | Accepted |
| `zero-or-more-iterations` | 17.4 | Accepted |
| `unreachable-block` | 17.4 | Accepted |
| `unreachable-initialization` | 17.2/17.4 | Accepted |
| `type-mismatch-numeric-width` | 17.1 | Accepted |
| `invalid-conversion` | 17.1 | Accepted |
| `nominal-same-layout-invalid-argument` | 17.1 | Accepted |
| `incorrect-record-field-type` | 17.1 | Accepted |
| `incorrect-array-element` | 17.1 | Accepted |
| `invalid-return` | 17.1 | Accepted |
| `unknown-nominal-type` | 17.1/18 | Accepted |
| `ambiguous-unannotated-literal` | 17.1 | Accepted |
| `unresolved-result-form` | 17.1 | Accepted |
| `bad-condition` | 17.1/17.4 | Accepted |
| `edge-operand-type` | 17.4 | Accepted |
| `missing-target` | 17.4 | Accepted |
| `non-dominating-value` | 17.4 | Accepted |
| `one-branch-initialization` | 17.2/17.4 | Accepted |
| `partial-record-initialization` | 17.2 | Accepted |
| `uninitialized-read` | 17.2 | Accepted |
| `use-after-move` | 17.2/17.4 | Accepted |
| `double-move` | 17.2/17.4 | Accepted |
| `move-one-branch` | 17.2/17.4 | Accepted |
| `move-in-loop` | 17.2/17.4 | Accepted |
| `read-write-conflict` | 17.3/17.4 | Accepted |
| `two-write-conflict` | 17.3/17.4 | Accepted |
| `premature-parent-end` | 17.3/17.4 | Accepted |
| `owner-write-during-loan` | 17.3/17.4 | Accepted |
| `move-while-borrowed` | 17.3/17.4 | Accepted |
| `expired-reference` | 17.3/17.4 | Accepted |
| `loan-backedge` | 17.3/17.4 | Accepted |
| `loan-on-one-path` | 17.3/17.4 | Accepted |
| `one-invalid-exit` | 17.2/17.3 | Accepted |
| `invalid-lifetime-escaping-ref` | 17.3 | Accepted |
| `missing-read` | 17.5 | Accepted |
| `missing-write` | 17.5 | Accepted |
| `missing-transitive-write` | 17.5 | Accepted |
| `missing-external-effect` | 17.5 | Accepted |
| `recursion-outside-Core0` | 17.5 | Accepted |
| `mutual-recursion-outside-Core0` | 17.5 | Accepted |
| `indirect-call-outside-Core0` | 17.5 | Accepted |
| `analysis-budget` | 17.4/18 | Accepted |
| `tamper-operand` | 17.7/18 | Accepted |
| `tamper-value-type` | 17.7/18 | Accepted |
| `tamper-args` | 17.7/18 | Accepted |
| `tamper-effects` | 17.7/18 | Accepted |
| `tamper-summary` | 17.7/18 | Accepted |
| `tamper-memory` | 17.7/18 | Accepted |
| `tamper-borrow` | 17.7/18 | Accepted |
| `tamper-errors` | 17.7/18 | Accepted |
| `tamper-flow` | 17.7/18 | Accepted |
| `tamper-callee` | 17.7/18 | Accepted |
| `tamper-contract` | 17.7/18 | Accepted |
| `tamper-unsupported` | 17.7/18 | Accepted |
| `tamper-hash` | 17.7/18 | Accepted |
| `tamper-origin` | 17.7/18 | Accepted |
| `tamper-index` | 17.7/18 | Accepted |
| `tamper-root` | 17.7/18 | Accepted |
| `tamper-revision` | 17.7/18 | Accepted |
| `tamper-duplicate` | 17.7/18 | Accepted |
| `tamper-terminator` | 17.7/18 | Accepted |
| `absent-source-evidence` | 17.7 | Accepted |
| `validator-out-of-budget` | 17.4/17.7 | Accepted |
| `CLI-and-separate-processes` | 15/17.7 | Accepted |
| `growing-functions-and-blocks` | 19 | Accepted |

В промежуточной версии расширенной матрицы прошли 99 из 100 сценариев. В `CLI-and-separate-processes` байты результата в уже загруженном процессе разошлись с байтами нового процесса при изменении реализации анализа памяти во время прогона. После фиксации исходников проверка прошла в отдельном запуске и в полном прогоне, указанном выше.

## Ограничения и передача в W3

- Анализ сохраняет различимые состояния путей. Их число может быстро расти. При исчерпании бюджета результат не получает допуск. Для произвольного условия и динамического индекса анализ консервативен. Требование входной инициализации может относиться ко всему формальному параметру даже при чтении лишь некоторой части.
- В расчёт стека входят явные stack.place и достижимые прямые вызовы. Размер физического кадра, сохранение регистров и размещение временных значений определяются при понижении.
- Статический анализ принимает нормативные контракты зарегистрированных портов. Внешняя среда и поведение машинного кода требуют собственных свидетельств. Числовые наблюдения получены для заданных данных и профиля Core0.
- Построитель и валидатор имеют отдельные точки входа и независимо проверяют форму артефакта, происхождение, сводки и связи сертификатов. Примитивные правила типов и переходов памяти общие. Ошибка в общем правиле может пройти обе проверки. Замороженные числовые эталоны и направленные подмены расширяют свидетельство приёмки.
- Отдельный потребитель должен получить RevisionID из доверенного источника и сверить SIR с W1. Один доменный хеш подтверждает целостность переданных байтов, а выбор исходной программы требует собственной привязки.

**Готовность.** Все обязательные критерии W2 приняты в испытанном профиле. Для начала W3 доступны канонические байты SIR/1, точная исходная идентичность и воспроизводимая команда проверки. Сохранение поведения при преобразовании в OIR подлежит проверке на этапе W3.

## Идентичность поставки

SHA-256 точных байтов [протокола](w2/tests/results.json) — `68848f2786b1d610c4e580f11e385f276c9173c9493db1d7dc977fa8a5cd6cbb`. SHA-256 файла relay.sir — `42142f7bf369b8b8ee4e4c9096bb193e88b11fb1ee37eb5f4898add9517dee05`. Доменный SIRHash приведён в разделе с примерами.

| Исходник W2 | SHA-256 |
|---|---|
| `w2/__init__.py` | `4660d07fd4149540b6ee7fdbd295fbd8531a07a454809d75e958573a48fa5bc5` |
| `w2/artifact.py` | `6e77b32c354bb491ad0d426a0d2a23ccd9c9041db2ad093b53297517215742f0` |
| `w2/aura.py` | `fd2aacdf9531f852582c2466f447ac1f15e6744b13d8cfba0d7e0d419ca86dca` |
| `w2/certificates.py` | `29b9fbca402a92b54998f01214b20f9da4ae3409721998c168ebf2fa6a1bd37a` |
| `w2/effects.py` | `0fbcf50d1806966ddd037058ac0698b6933f5adeb442674e387107ca15c07ab1` |
| `w2/flow.py` | `cf458b58c3152810546dc36ec460b7377217c1186b47e43e337a52848b1b0a72` |
| `w2/memory.py` | `73b3a7959c67eb1cadf4a27e7c60bb3f5753655828279a0131170bc52b092882` |
| `w2/numeric.py` | `0f835cef72bd5512458c40756b83ec0daba4590c25739b03e8aa13206c1f287d` |
| `w2/semantic.py` | `b082ff4c956bea99780250f111289c12d5a49e3142e3b5f4fc3444202ff95dfe` |
| `w2/tests/accept.py` | `29bcd22237628027255455e881ed402ce723b7b7a055ad795ee1d541f99846c7` |
| `w2/tests/assertions.py` | `fc4d383ba849209f0a3e67776e24761423bbe19e17ef32bce091369bc2ac9d63` |
| `w2/tests/extended.py` | `1ef1d78563f376d0c195ffcbafc9964749b0992d6a6af9fb97c524c74eb06dfa` |
| `w2/tests/programs.py` | `975bdc48908c13d3b0ca6fbbc87e69e62cdb8757ae52ac8fff48c56c3346c1d9` |
| `w2/typing_core.py` | `f32e200d76ea228b891afd85660942f5f82b0df256e21bf66752f83dd47ee45b` |
| `w2/validator.py` | `f4de110da9c3843bf2c52612c746b188e060947d67c8c95a794c6b71c5b5ede5` |
