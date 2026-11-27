# AURA Programming Language

Рабочая версия компилятора — Core0 RC1. На Linux x86-64 команда `aura-core0` поддерживает нативный Frontend W8.5, семантическое ядро W8.6 и Backend W8.7. Флаги `--frontend native --semantic native --backend native` включают нативную обработку от исходного проекта до ассемблера для W5. Режим `--backend compare` сравнивает два маршрута на одном SIR, включая объектные файлы, ELF и фактическое исполнение. Без флагов действует Python Bootstrap. [Отчёт W8.7](evidence/bootstrap/W8.7_ACCEPTANCE.md) · [Отчёт W8.6](evidence/bootstrap/W8.6_ACCEPTANCE.md) · [Реестр W8.5](manifests/native-frontend.json) · [Реестр W8.4](manifests/migration.json)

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
