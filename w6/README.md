# AURA W6 · Как запустить проверку

Команды выполняются из корня проекта в Ubuntu 26.04 x86-64. Из PowerShell перейти туда можно командой `wsl -d Ubuntu --cd /mnt/c/Projects/AURA`. Для поставки использованы системный Python 3, jsonschema с зависимостями, Linux seccomp и GNU objdump. Для повторной **сборки** потребуются также инструменты зафиксированного W5. Их версии и SHA-256 находятся в `w6/manifest.json`.

## Проверка сохранённого проекта

```sh
sh w6/aura validate --full w5/examples/F-modules.cj1 --output /tmp/f-validation.json
sh w6/aura validate w5/artifacts/programs/F-modules/F-modules.manifest.json --source w5/examples/F-modules.cj1
sh w6/aura validate --stage mir w5/artifacts/programs/F-modules/F-modules.build/module.mir --source w5/examples/F-modules.cj1
sh w6/aura validate --stage object w5/artifacts/programs/F-modules/F-modules.build/unit0000.o --source w5/examples/F-modules.cj1
sh w6/aura validate --stage elf w5/artifacts/programs/F-modules/F-modules
sh w6/aura validate --stage execution w5/artifacts/programs/F-modules/F-modules
sh w6/aura validate --report "$(python3 -c 'import json; print(json.load(open("/tmp/f-validation.json"))["validationID"])')"
```

Вместо оболочки можно выполнить `python3 -B -m w6.cli validate` с теми же аргументами. Код процесса 0 означает `Accepted`, 1 — `Rejected`, 2 — `Unknown`. Поля `checked` и `unchecked` относятся к конкретному запросу. Результат проверки до MIR охватывает только префикс цепочки. Ключ `--fresh` требует заново выполнить проверки. Ключ `--store` выбирает каталог владельца для свидетельств. Доступ на запись в этот каталог даёт полномочия издателя свидетельств. Для независимой проверки чужой поставки выбирайте собственный каталог.

Для нового приложения владелец выбирает канонический файл через `--source`. Автоматический выбор источника по RevisionID ограничен зафиксированными примерами W5. В архиве сборки должны находиться манифест, файл приложения и принадлежащий ему каталог `<имя>.build`. Для отдельных стадий достаточно предшествующих слоёв. На стадии `frontend` проверяется `sources.json`, на `sir`, `oir`, `mir` — соответствующий `module.*`. Стадия `assembly` принимает `module.s` и читает сохранённый комплект ассемблерных файлов. Стадия `object` проверяет также разбиение на `unit*.s/.o`, стартовый код и совокупный объект. Для полного режима укажите при сборке `--keep-intermediates`.

## Генерация, ошибки и повторная сборка

```sh
sh w6/aura validate --generate core0 --seed 91 --output /tmp/generated.cj1
python3 -B w5/aura.py build /tmp/generated.cj1 --output /tmp/w6-example --keep-intermediates
sh w6/aura validate /tmp/w6-example.manifest.json --source /tmp/generated.cj1
sh w6/aura validate --mutations w5/artifacts/programs/L-external/L-external --source w5/examples/L-external.cj1
sh w6/aura validate --reproducibility w5/examples/F-modules.cj1
```

## Повторить приёмку

```sh
python3 -B -m w6.generate produce
python3 -B -m w6.number_inputs
python3 -B -m w6.generate negatives
python3 -B -m w6.generate check
python3 -B -m w6.tests.ir_faults
python3 -B -m w6.tests.machine_faults
python3 -B -m w6.numeric
python3 -B -m w6.repro
python3 -B -m w6.adversarial
python3 -B -m w6.tests.provenance_faults
python3 -B -m w6.tests.manifest_bytes
python3 -B -m w6.tests.no_llvm
python3 -B -m w6.tests.compiler_fault
python3 -B -m w6.tests.endpoints
python3 -B -m w6.acceptance
```

Проверить комплект **до** повторных испытаний можно командой `python3 -B -m w6.delivery verify --expected-sha256 <доверенный-хеш-манифеста>`. Новый запуск создаёт новые датированные свидетельства, замеры времени и отчёты. Для сравнения с исторической поставкой запускайте испытания в отдельной копии проекта. Проверка целостности без внешне сохранённого хеша проверяет внутреннюю согласованность комплекта.

## Предмет проверки

Критерии профиля закреплены в `w6/criteria.json` и в идентифицированных реализациях проверок. Ожидаемые вычисления и портовые ответы задаёт наблюдатель. Запуск ELF получает копию отобранных байтов, пустое окружение и фиксированный режим дескрипторов. Фильтр seccomp и ограничения Linux сокращают системные вызовы и ресурсы процесса. Граница доверия включает ядро Linux, интерпретатор проверяющей стороны, каталог поставки и каталог свидетельств владельца. [Документация ядра Linux о seccomp](https://docs.kernel.org/userspace-api/seccomp_filter.html)

В полном режиме сравниваются поведение канонического источника, SIR, OIR, затем доступные наблюдателю признаки запуска ELF. Значения памяти и права владения внутри процесса отслеживают эталонные модели и статические проверки. Запись в порт, границы записей, stderr, код выхода и сигнал наблюдаются на реальном процессе. Числовые испытания дополнительно выносят наружу полезную нагрузку, тип и первую точку ошибки в специальном формате записей.

