# AURA Programming Language

Рабочая версия языка — Core0 RC1. На Linux x86-64 режим `--compiler native` включает драйвер W8.8. Он проводит выбранную ревизию через нативные Frontend, Semantic Core и Backend до проверенного ELF. Режим `--compiler compare` собирает один снимок двумя реализациями, сравнивает артефакты и запускает оба ELF. По умолчанию действует Bootstrap. Поэтапные флаги W8.5–W8.7 по-прежнему доступны через `aura-core0`. [Отчёт W8.8](evidence/bootstrap/W8.8_ACCEPTANCE.md)

## Нативная сборка

Stage 1 запускается отдельным ELF в Linux. Из корня репозитория выполните `evidence/bootstrap/w8.9/aura-stage1 build native/stage1/examples/arithmetic.cj1 --output /tmp/aura-stage1/program`. Запустите `/tmp/aura-stage1/program` и проверьте код возврата 67 командой `echo $?`. Для команд под именем `aura-stage1` добавьте `$PWD/evidence/bootstrap/w8.9` в PATH. [Условия сборки и результаты испытаний W8.9](evidence/bootstrap/W8.9_ACCEPTANCE.md)

В Ubuntu x86-64 из корня проекта добавьте существующую команду в PATH и соберите пример.

```sh
export PATH="$PWD/bin:$PATH"
aura build w5/examples/F-modules.cj1 --compiler native --target linux-x64 --profile core0 --output /tmp/aura-native/program
aura inspect /tmp/aura-native/program
aura validate w5/examples/F-modules.cj1 --output /tmp/aura-native/program
aura run /tmp/aura-native/program
echo "$?"
```

Ожидаемый код выхода — 109. Рядом с ELF появятся `program.manifest.json` и `program.build/` с исходным снимком и промежуточными артефактами. Параметр `--cache <каталог>` сохраняет принятый OIR для повторной сборки с проверкой входов и нативной валидацией. Те же команды доступны через `sh ./aura-core0` с явным `--compiler native` для сборки и проверки. Файл `./aura` входит в зафиксированную поставку W5. Имя `aura` из `bin/` открывает обновлённый CLI.

## Сборка из корня

В Ubuntu 26.04 x86-64 выполните из корня рабочего дерева Git следующие команды.

```sh
python3 -B tools/restore_rc1.py --restore-missing
sh ./aura-core0 build w5/examples/F-modules.cj1 --output /tmp/aura-example/program
sh ./aura-core0 validate w5/examples/F-modules.cj1 --output /tmp/aura-example/program
/tmp/aura-example/program
echo "$?"
```

Ожидаемый результат — код 109 при пустом выводе. Первая команда восстанавливает только отсутствующие файлы из закреплённого архива. В существующей проверенной папке она покажет `restored: 0`. При несовпадении имеющегося файла операция завершается до записи. Проверку без записи выполняет `python3 -B tools/restore_rc1.py`. Для строгой сборки требуются версии инструментов из [инструкции RC1](w7/README.md).

## Материалы проекта

- [Нативный Frontend W8.5, его профиль, команды и результаты проверки](evidence/bootstrap/W8.5_ACCEPTANCE.md)
- [Выбор реализации CJ1, результаты интеграции и повторение испытаний W8.4](evidence/bootstrap/W8.4_ACCEPTANCE.md)
- [Сравнительная проверка компонента W8.3, полный журнал и команды повторения](evidence/bootstrap/W8.3_ACCEPTANCE.md)
- [Сборка, запуск и испытания нативного компонента W8.2](evidence/bootstrap/W8.2_ACCEPTANCE.md)
- [Карта рабочей папки, зависимости и план W8](docs/bootstrap-migration.md)
- [Приёмка W8.1](W8.1_ACCEPTANCE.md) и [задание W8.2](docs/W8.2.md)
- [Спецификация Core0](spec/Core0.md) и [приёмка RC1](W7_ACCEPTANCE.md)
- [Архив самостоятельных прежних версий](archive/README.md)

Папки `w1/`–`w7/` содержат действующие модули одного Python Bootstrap и свидетельства их квалификации. Точка входа `aura-core0` обращается к этому коду. Историческая команда `aura` воспроизводит интерфейс W5.
