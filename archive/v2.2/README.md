# AURA V2.2 — надёжность длительных операций

После резервирования товара магазин сохраняет обязательство вместе с платёжной задачей. При окончательном отказе или отмене до отправки ядро запускает локальную компенсацию. Если платёж подтверждён, но обработчик заказа завершился ошибкой, ядро сохраняет квитанцию и восстанавливает публикацию по ней. При неизвестном исходе оплаты резерв сохраняется. [Архитектура](ARCHITECTURE.md) · [Независимая проверка](VALIDATION.md) · [Фактическая приёмка №019](evidence/RESULTS.md)

## Быстрый запуск

Распакуйте архив в рабочий каталог и перейдите в `v2.2`. Готовые нативные ядра и отдельные платёжные адаптеры находятся в `bin/windows` и `bin/linux`. Команды демо используют Python 3.9+. Для проекта укажите **новый** каталог на локальном диске. В WSL предпочтителен домашний каталог Ubuntu.

В первом терминале Linux выполните следующие команды.

```sh
python3 demo/shop.py ~/aura22-shop init
python3 demo/shop.py ~/aura22-shop serve
```

В Windows используйте PowerShell.

```powershell
python demo/shop.py "$env:LOCALAPPDATA/aura22-shop" init
python demo/shop.py "$env:LOCALAPPDATA/aura22-shop" serve
```

Оставьте исполнитель работающим. Во втором терминале передайте заказ на дорогой комплект. Его цена 1200, а демонстрационный платёжный адаптер подтверждает суммы до 1000 включительно.

```sh
python3 demo/shop.py ~/aura22-shop order 1 K kit 1
python3 demo/shop.py ~/aura22-shop status
python3 demo/shop.py ~/aura22-shop obligations
python3 demo/shop.py ~/aura22-shop audit
```

Когда поле `pending` в `status` станет нулём, у заказа K будет статус `declined`, его обязательство перейдёт в `compensated`, а доступный остаток `kit` вернётся к 2. В `audit` ожидаются `compensated=1` и `pending=0`. Во втором PowerShell те же команды принимают путь `"$env:LOCALAPPDATA/aura22-shop"` и запускаются через `python`.

Для браузерного магазина в ещё одном терминале выполните `python3 demo/storefront.py ~/aura22-shop --port 8080` либо `python demo/storefront.py "$env:LOCALAPPDATA/aura22-shop" --port 8080`. Откройте [локальную витрину](http://127.0.0.1:8080/). Команда `stop` в `demo/shop.py` штатно завершает исполнитель. Для продолжения используйте `resume`, затем `serve` на том же каталоге.

## Управление обязательствами

В таблице `PROJECT` означает подкаталог `project` внутри каталога демо. Идентификаторы доступны в `s-obligations`. Полномочия владельца требуются для управления локальным проектом.

| Команда нативного ядра | Результат |
| --- | --- |
| `aura PROJECT s-obligations shop` | Показывает заказ, ID первоначального действия, ID компенсации, основание решения и историю попыток. |
| `aura PROJECT s-cancel shop PAYMENT_TASK_ID` | Позволяет отменить ожидающую оплату. После фиксации внешнего намерения ядро отвечает `too-late`. |
| `aura PROJECT s-pump shop` | Выполняет один ограниченный шаг. Применяется для наблюдения промежуточных состояний. |
| `aura PROJECT s-drain shop` | Завершает готовую работу, включая разрешённые попытки восстановления. Отложенное на разбор обязательство остаётся доступно для осмотра. |
| `aura PROJECT s-redeliver shop PAYMENT_TASK_ID` | Доставляет ранее зарегистрированный результат по его исходному ID. |
| `aura PROJECT s-redeliver-comp shop COMPENSATION_ID` | Проверяет существующее право на компенсацию и распознаёт повтор её события. |
| `aura PROJECT b-audit shop` | Независимо сводит записи о резервировании, оплате и компенсации с текущим запасом и заказами. При расхождении команда завершается ошибкой. |
| `aura PROJECT s-replay shop` | Воспроизводит приём входов и публикации, сверяет сохранённые попытки и проверяет бизнес-баланс. |

`s-serve`, `s-drain` и `s-pump` требуют единственного координатора. Для пошаговой демонстрации используйте отдельно инициализированный магазин без запущенного `serve`.

## Сборка

Нужны CMake 3.20+, компилятор C++17 для x64 и Python для тестов. Для Linux нужны заголовки OpenSSL Crypto, системные потоки и статические системные библиотеки для процесса адаптера. В Windows используются MSVC и Windows SDK. Python обслуживает демо, витрину и стенд приёмки.

```sh
cmake -S . -B build-linux -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build-linux --parallel
ctest --test-dir build-linux --output-on-failure
cmake --install build-linux --prefix .
```

```powershell
cmake -S . -B build-win -A x64
cmake --build build-win --config Release --parallel
ctest --test-dir build-win -C Release --output-on-failure
cmake --install build-win --config Release --prefix .
```

## Проверка готовой сборки

```sh
python3 tests/obligations.py bin/linux/aura
python3 tests/obligation_author.py bin/linux/aura
python3 tests/compare_platforms.py evidence
bin/linux/aura evidence/offline b-audit shop
bin/linux/aura evidence/offline s-replay shop
```

На Windows укажите `bin/windows/aura.exe` и `python`. Для проверки автономного образа каталог образа должен допускать создание файла блокировки. Образ не содержит рабочего разрешения на платёж или адреса исполняемого адаптера.

## Состав выпуска

- [Рабочая модель магазина](demo/shop22.json) и [шаблон владельца](demo/shop22-template.json).
- [Испытательная ревизия](demo/shop22-faults.json) с детерминированными ошибками обработки отдельных тестовых заказов. Рабочая модель обслуживает те же идентификаторы штатно.
- [Исполнитель и журнал](src/lifecycle.cpp), [управление внешними вызовами](src/service_execute.cpp), [валидатор обязательств](src/obligation_validation.cpp) и [протокол адаптеров](PROTOCOL.md).
- [Приёмочные сценарии](tests/obligations.py), [негативные проверки целостности](tests/obligation_integrity.cpp) и [протокол автономного создания приложения](evidence/ai/REPORT.md).

V2.2 работает на одном компьютере. Платёж в демо подтверждает локальный процесс с устойчивым реестром квитанций. Выпуск реализует локальную компенсацию запаса. Возврат денег через банк и ручное разрешение спора об оплате требуют отдельного прикладного протокола. Условия перехода в `review` и `owner-required` описаны в [архитектуре](ARCHITECTURE.md).
