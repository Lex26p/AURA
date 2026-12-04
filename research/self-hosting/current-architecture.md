# Действующий компилятор на Linux x86-64

**В AURA уже есть компилируемые компоненты собственного компилятора.** Нативный R9/1 принимает решения по семи входам ABI. Python-хост читает документы, разрешает модули, строит план и выпускает машинные инструкции структурного профиля. Публичные команды связывают эти компоненты с инструментами Linux. Степень самостоятельности зависит от того, какой маршрут выбран и кто именно принял решение. Исходная ревизия SH1 — `0a22a2cd195712aea44bd6eaa7d6258bc2f70961`. [Драйвер][cli] · [Квитанция нативного производителя][r9] · [Итог O8][o8]

## От команды к исполняемому файлу

| Вход и условие | Кто допускает и понижает | Кто строит и проверяет выход |
|---|---|---|
| `sh aura build-compiler` | Python `build_compiler → bootstrap.produce` сверяет и запускает принятый хост R7/1. Четыре исходника Core0 и три политики Core1 дают семь объектных единиц. Для Core1 компилируются также полученные carrier, чтобы материализовать объекты по уже проверенным хешам. | C-компилятор связывает единицы с `transport.c`. Сверяются ELF, семь объектов, входы и производитель с принятой R9. `install_producer` публикует закреплённое содержимое R9-архива, ответ содержит `localRebuild`. Это воспроизводимость определённого производителя. [Реализация][boot] · [Сверки и установка][install] |
| `sh aura build`, `project.profile=Core0` | Оболочка `aura` запускает Python CLI. CLI фиксирует входной файл и передаёт его в архивный `tools/core0-stage2` с исходным хранилищем. | Архивный Stage 2/W5 выдаёт машинный продукт и свой манифест. Текущий драйвер публикует принятый комплект. [Вход][aura] · [Маршрутизация][main] |
| Core1, ранние профили вплоть до системных R7 | Python выполняет структурный допуск, расчёт контекста и кодирование. В базовом случае `wire.analyze` получает от нативного ядра принятый план типов/функций. Для generics, borrow, allocation, task и system задействуются профильные анализаторы, режимы нативного ядра и соответствующие carrier. | Логический `module.sir` и Core0 `carrier.cj1` передаются в `checked_backend`. Он связывает захваченный carrier с физическими `backend.sir`, `module.oir`, `module.mir`, ассемблером, квитанциями Stage 2 и ELF. Для требующих этого профилей выполняется дополнительная компоновка с Runtime или поставщиком. [Распределение ролей][legacy] · [Сверка W5][w5] |
| Core1 `data-flow/1` без `structured-places/1` | `flow_semantic.analyze` строит семантический план, используя нативную политику `--flow`. `flow_backend.encode` кодирует его в carrier. `encoding_gate` повторяет кодирование, сравнивает переданные байты. | Тот же архивный W5 выполняет физическое понижение. Затем `flow_link` связывает результат с платформенными объектами. [Путь R9][flowbuild] · [ABI решения по ребру][fwire] |
| `structured-places/1`, в том числе R12–R19 | `structured_build.resolve` и при необходимости `system_modules.prepare` дают разрешённый документ. `Analysis(model, FlowPolicy(image)).run()` строит `StructuredPlan/2`. От него получаются типизированный `SIR/2` и инструкции `structured.s`. | GNU as выпускает `structured.o`. Используются C Runtime, условные ABI- и стартовые объекты, GNU ld или hosted-линковка через cc. R16 связывает операции с настоящими байтами и релокациями. [Допуск][sbuild] · [Эмиссия и сборка][compile] · [Аттестация][native] |
| `scalar-fp/1` внутри структурного пути | `scalar_fp.lower` выделяет типизированные `fp.*` по ID вхождения из SIR. Это именно те операции, для которых записываются `scalar-oir.json` и `scalar-mir.json`. Выбор инструкции, суффикса и режима среды передаётся эмиттеру. | Тот же `structured.o`, ELF и R16. Проверяются побитовые значения, SSE2, округление, NaN и восстановление MXCSR. В прочих структурных программах нет общей физической цепочки OIR/MIR между SIR и генератором. [Преобразование][fp] · [Продукты и численные эталоны R19][fpev] |

**Пример для разбора границы.** У структурного Q1/U64 Python знает тип результата и поле однословной Copy-записи. O3 изменил путь возврата этого поля прямо в место результата. R16 проверяет связь исходного операнда с реальным машинным диапазоном. Нативный `--flow` по-прежнему отвечает на отдельный запрос о допустимости вызова или перехода. На примере одной функции видны три разных результата — решение о типе, машинная запись и проверенное происхождение. [Структурный анализ][sem] · [Проверка назначения][destination] · [Контроли O8][oecompiler]

## Кто принимает решения

| Часть | Вход, решение, выход |
|---|---|
| Чтение и форма | `tools/core1_profile.py` читает ограниченный объём, определяет Core0/Core1, применяет ограничения чисел, отвергает дубли ключей, проверяет профиль/каталоги. `frontend.py` предоставляет структурные предикаты и `admit` базового Core1. В структурной ветви он используется также как источник общего типа диагностики. Решения о типах тела и владельцах находятся дальше. [Загрузчик][read] · [Базовый frontend][front] |
| Модули, имена и символы | `structured_build.resolve` разрешает соседние либо закреплённые модули, проверяет путь, хеш и суммарный бюджет. Для Mod/1 `module_package` и `system_modules` разрешают точный lock, зависимости, импорт, видимость и переименование номинальных идентичностей. `Analysis` заполняет таблицы объявлений, функций и происхождения типа, отвергает дубликаты, связывает точку входа. На выходе известны точные исходники и квалифицированные определения. [Разрешение][sbuild] · [Пакеты][pkg] · [Связи системных модулей][sysmod] |
| Типы, layout и специализации | `Analysis.layout/instance` используют профильные таблицы размеров, выравниваний и полей, подставляют аргументы типа/свидетеля, проверяют согласованность и бюджет. R19 добавляет проверку шаблонов и конечной раскладки номинальных экземпляров с дескрипторами. Принятый экземпляр несёт тело, типы вхождений, параметры, результат и место определения. Эти решения для структурного профиля принимает Python. [Анализ][sem] · [Номинальные типы][nom] · [Раскладка][lay] |
| Владение, заимствования и эффекты | Проверяющий тела выбирается по профилю. `OwnedBody` отслеживает перемещения и доступ к местам, `RegionBody` привязывает возвращаемые ссылки и pending-обязанности. Машинный/конкурентный слой добавляет соглашения foreign, отправку владельца и worker-affinity. `consistency_semantic.complete` вычисляет прямые и транзитивные эффекты до неподвижной точки, режимы аргументов, порядок очистки и допустимость эффектов экспорта. У раннего `--borrow` отдельная функция AURA, ограниченная своим входным кадром. [Владение][owned] · [Регионы][reg] · [Worker][exec] · [Эффекты и SIR][cs] |
| Управление потоком | Хост проверяет структуру ветвей, параметры и типы исходя из контекста. `FlowPolicy.edge(expected_count, actual_count, compatible)` посылает эти три слова принятой AURA-политике через нативный образ. Физический кадр — 4 096 U32; значимый результат в слове 10. Обработчик подтверждает длину, неизменность входной тройки и согласованность вердикта с exit code. Корректность всего графа данным ответом не устанавливается. [Flow ABI][fwire] · [Тело политики][policy] · [Транспорт][trans] |
| IR, машинный ABI и код | `consistency_semantic.sir` формирует типизированную проекцию с хешем плана, ID функций и операций, ownership, cleanup и эффектами. `structured_backend.encode` выбирает генератор нужного профиля, строит единый индекс функций и испускает ассемблер в закреплённом порядке. `machine_abi` определяет допустимые внешние сигнатуры/представления SysV, `machine_abi_backend` выпускает мосты и проверяет вход поставщика. Внутреннее `aura-private/1` отличается от внешнего SysV. [SIR][cs] · [Эмиссия][encode] · [ABI][abi] · [Мосты][abib] |
| Происхождение машинного результата | `lowering-map.json` привязывает вхождения к ассемблеру. По объекту, разбору листинга и итоговым символам строятся `native-control.json` и `native-machine.json`. Это проверяемые сведения о реальном результате. `verify_ir` проверяет набор файлов, источники, среду, связь Plan/SIR, объекты, link и корень. Отдельный `verify` воспроизводит семантический допуск, повторяет эмиссию и линковку и принимает внешний ожидаемый BuildID. [Наблюдение и сравнение][native] · [Verify][gate] |
| Публикация и R17 | `publish_verified` проверяет комплект перед переключением видимого продуктового пути. `aura-ai` запускает отдельный CLI для Query, Get, Inspect, Validate, Patch, Diff/Semantic Diff, History, Build и Verify. За транзакцию отвечают workspace, ожидаемая ревизия и хеши. В процессе объектной сборки проверяются идентичность плана и окружение; повторное использование отдельных объектов ограничено точным совпадением входов. Независимый Verify вызывается отдельно. [Издатель][pub] · [Диспетчер R17][ai] · [Рабочий процесс сборки][objworker] |

## Девять обязательных точек чтения

| Файл | Фактическая ответственность в этой ревизии |
|---|---|
| [compiler.cj1][src] | Канонический источник ядра раннего Core1 на AURA **в профиле Core0**. В проекте `auraCore1Compiler` модуль `app` содержит 20 определений, в том числе `compileCore1`, `construct`, `matchSum` и `checkType`. Стандартный `app.run` возвращает 0. В собираемом нативном образе C-транспорт вызывает символ `compileCore1` напрямую. |
| [author.py][auth] | Сопровождает алгоритм в форме исходного описания и материализует `compiler.cj1` и `generic.cj1`. В `bootstrap.sources()` закреплены конкретные CJ1. Регенерация авторским скриптом не является шагом штатного `build-compiler`. |
| [bootstrap.py][boot] | Проверяет архив предыдущего производителя, его ELF, манифест и идентичность Stage 2, запускает R7, сверяет объекты, связывает принятые единицы с транспортом и формирует квитанцию локальной пересборки. |
| [cli.py][cli] | Выбирает маршрут по профилю и разрешённым возможностям, допускает подходящего производителя, проводит Build/Inspect/Verify/Package и передаёт в публикацию. Здесь расположены решения об идентичности компилятора и допустимых входах линковки. |
| [frontend.py][front] | Предикаты формы, имён и низкоуровневых деклараций, диагностика, базовый допуск Core1. Загрузчик байтов и пакетный resolver имеют собственные точки входа. |
| [structured_semantic.py][sem] | Общий анализатор структурного пути, построение таблиц и специализаций, выбор вариантов анализа тела и фиксация типизированного плана. В нём принимаются содержательные решения языка. |
| [structured_backend.py][compile] | Физическое понижение структурного плана. Формирует старт, размещает результаты, испускает тела, при нужном профиле подключает FP-решения, проверяет вызовы и связывает объекты платформы. |
| [transport.c][trans] | Вход `main`, выбор одного из семи режимов, синхронный бинарный ввод/вывод, очистка служебной части кадра и согласование кода выхода. Не принимает решения о типах структурных программ. |
| [README.md компилятора][nread] | Путеводитель по маршрутам и историческим гарантиям с отсылками к проверяемым контрактам. Фактический путь выбирают CLI и полученные квитанции. |

## Какие свойства O2–O7 наследует перенос

| Этап | Принятый результат на стороне O8 | Что должно пережить замену компонента |
|---|---|---|
| O2 | CC-05 устранил временные полные срезы секций у 13 358 сверок PMM. Их объём сократился с 861 729 374 до 0 байт. Локальная медиана 98,4 → 82,0 мс. CC-01: 8 500 → 194 вставки в пяти планах. CC-02: Q4 прочитан один раз для префикса и SHA. CC-04: вместо 66 537 сравнений владельца — 936 вставок и 1 718 поисков. | Закрепить один объект проверки и полное покрытие диапазонов/рёбер/релокаций, общий индекс на план и один открытый дескриптор ELF. Новый производитель не получает права пропускать независимую проверку. [Оракулы O8][oecompiler] |
| O3 | Возврат поля `values.encode` в Q1/U64 использует место результата непосредственно. В теле 21 → 17 инструкций, 65 → 51 байт, кадр 32 → 16. Устойчивое сквозное ускорение не установлено. | Переносить условие применимости, источник поля, destination и отрицательный контроль, сохранить прежний путь для несовместимых типов и FP. [Проверка машинного кода][o3] |
| O4 | Guarded R5_READ в R6 использует уже найденный Buffer внутри текущего lock. На семи чтениях 14 → 7 поисков. Локальная выгода доказана для последнего из 576 буферов при одном и четырёх workers. | Сохранить владение, права, stale/borrow/границы и длительность жизни ссылки. C Runtime может сохранить этот участок в прежнем виде. [Квитанция Runtime][oert] |
| O5 | Решение оставить действующий планировщик. Для Q4 проверены результаты при разных ширинах, освобождение и join. У постоянной команды R15, work stealing или lock-free channel нет основания для включения в перенос. | Удержать контракт и данные наблюдения, пересматривать выбор только при новой нагрузке. [Приёмка O5][o5] |
| O6 | В Q8 при Patch построено 186 узлов вместо 372 и 195 рёбер вместо 390, Diff посетил 377 вместо 754 рёбер. Get поля definition не читает CJ1 при прежнем ответе в 394 байта. Выигрыш по времени всей транзакции не доказан. | Индекс, стабильные ID и адресные ответы остаются привязаны к ревизии. Проверить конфликт конкурентной публикации, retired ID, объектную идентичность и результат Build/Verify. [Интерфейс O8][oeai] |
| O7 | Полный Q4 проходит R16. От него воспроизводимо получается отдельный ELF поставки 928 792 байта вместо 1 054 160, экономия 125 368 байт файла. Автоматические GC/ICF отклонены для штатной сборки. | Проверять производную поставку через закреплённый полный родитель, инструмент и допустимые различия. Состав секций, TLS, CRT, pthread, корни и байты кода сохраняют свои контракты. [Поставка O8][oedist] |

O8 сопоставил продукты R19 с конечным производителем O7 `d82b75bd0c8c652c6b29f5a72e852c2458c00f82`. Собственный коммит O8 закрепляет свидетельства и средства квалификации. Эти роли следует записывать отдельно от фиксированного BuildID нативного R9/1. [Манифест O8][om] · [Языки реализации и зависимости](implementation-inventory.md) · [Предлагаемая архитектура](target-architecture.md)

[cli]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/cli.py
[r9]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/core1/r9-compiler.manifest.json
[o8]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/optimization/O8_ACCEPTANCE.md
[boot]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/bootstrap.py#L97-L210
[install]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/cli.py#L76-L116
[aura]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/aura
[main]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/cli.py#L338-L461
[legacy]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/cli.py#L159-L262
[w5]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/cli.py#L119-L156
[flowbuild]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/flow_build.py
[fwire]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/flow_wire.py
[sbuild]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/structured_build.py#L22-L137
[compile]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/structured_backend.py#L455-L537
[native]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/consistency_native.py
[fp]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/scalar_fp.py
[fpev]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/core1/r19-numeric.json
[sem]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/structured_semantic.py
[destination]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/consistency_destination.py
[oecompiler]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/optimization/o8-compiler.json
[read]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/tools/core1_profile.py
[front]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/frontend.py
[pkg]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/module_package.py
[sysmod]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/system_modules.py
[nom]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/nominal_generics.py
[lay]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/data_layout.py
[owned]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/data_ownership.py
[reg]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/region_semantic.py
[exec]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/execution_profile.py
[cs]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/consistency_semantic.py#L286-L354
[policy]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/flow-policy.cj1
[trans]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/transport.c
[encode]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/structured_backend.py#L347-L393
[abi]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/machine_abi.py
[abib]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/machine_abi_backend.py
[gate]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/consistency_gate.py
[pub]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/publication.py
[ai]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/ai_cli.py
[objworker]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/ai_object_worker.py
[src]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/compiler.cj1
[auth]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/author.py
[nread]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/native/core1-compiler/README.md
[o3]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/optimization/O3_ACCEPTANCE.md
[oert]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/optimization/o8-runtime.json
[o5]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/optimization/O5_ACCEPTANCE.md
[oeai]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/optimization/o8-interface.json
[oedist]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/optimization/o8-distribution.json
[om]: https://github.com/Lex26p/AURA/blob/0a22a2cd195712aea44bd6eaa7d6258bc2f70961/evidence/optimization/o8-build-manifest.json
