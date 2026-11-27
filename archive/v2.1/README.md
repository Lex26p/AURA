# AURA V2.1 — постоянное исполнение

Магазин принимает заказы после запуска, резервирует общий остаток, обращается к отдельному платёжному процессу и создаёт уведомление по его ответу. Владелец может остановить приложение с очередью и продолжить работу из сохранённого состояния. История принятых входов и результатов позволяет воспроизвести публикации на другой ОС. [Архитектура](ARCHITECTURE.md) · [Приёмка №018](evidence/RESULTS.md) · [Протокол работы ИИ](evidence/ai/REPORT.md)

## Запуск магазина

Распакуйте весь выпуск в свой рабочий каталог. Команды ниже выполняются из `v2.1`. Укажите **новый** локальный каталог для рабочих данных. В Linux используйте локальную файловую систему с поддержкой устойчивой записи и блокировок, например домашний каталог WSL. Демо на Python 3.9+ вызывает поставляемые нативные ядро и адаптер.

**Первый терминал, Linux x64**

```sh
python3 demo/shop.py ~/aura-shop init
python3 demo/shop.py ~/aura-shop serve
```

**Второй терминал, Linux x64**

```sh
python3 demo/shop.py ~/aura-shop order 1 A tea 1
python3 demo/shop.py ~/aura-shop order 2 B tea 1
python3 demo/shop.py ~/aura-shop status
python3 demo/shop.py ~/aura-shop results
python3 demo/shop.py ~/aura-shop stop
```

**Windows x64, PowerShell**

```powershell
python demo/shop.py "$env:LOCALAPPDATA/aura-shop" init
python demo/shop.py "$env:LOCALAPPDATA/aura-shop" serve
```

Из второго PowerShell выполните те же команды `order`, `status`, `results` и `stop`, заменив `python3` на `python`, а путь к каталогу на `"$env:LOCALAPPDATA/aura-shop"`. Полученная квитанция `accepted` подтверждает запись входа. Когда в `status` поле `pending` станет нулём, у A будет статус `paid`, у B — `sold-out`. Демо начинает с одной единицы `tea`. Номера 1 и 2 принадлежат источнику `user` и определяют порядок подачи. Повтор того же номера и содержимого в текущем сегменте возвращает исходные ID.

После `stop` дождитесь выхода первого процесса. Выполните `resume`, затем снова `serve` в первом терминале. Незавершённые задачи остаются в очереди. `pause` оставляет процесс в ожидании до `resume`. В отдельном терминале можно выполнить `replay` для проверки сохранённой истории. Для удаления завершённого заказа из текущего состояния подайте новый вход, например `archive-order 3 A`. При заполнении истории дождитесь `pending=0`, выполните `pause`, `rotate <новый-каталог-архива>` и `resume`. Имя архива задаётся полным путём. Храните архивы по порядку сегментов.

## Витрина магазина

Оставьте `serve` запущенным. Для отдельной демонстрации используйте свежий каталог, чтобы на складе снова была одна единица `tea`. В ещё одном терминале запустите витрину и откройте [магазин на этом компьютере](http://127.0.0.1:8080/).

```sh
python3 demo/storefront.py ~/aura-shop --port 8080
```

```powershell
python demo/storefront.py "$env:LOCALAPPDATA/aura-shop" --port 8080
```

Форма показывает каталог и отправляет заказ в работающий экземпляр AURA. Доступны также `POST /orders` с JSON `{"id":"A","sku":"tea","qty":1}` и `GET /orders/A` со статусом и уведомлением покупателю. Единственная локальная витрина проекта использует последовательность источника `component`. Для одновременного ввода через CLI используйте `user`. Идентификатор заказа можно безопасно повторить с теми же параметрами в текущем сегменте и после ротации, пока заказ остаётся в состоянии. Используйте новый ID для новой покупки. [Исходник витрины](demo/storefront.py) · [Проверка HTTP-входа](tests/storefront.py)

## Сборка и тесты

Требуются CMake 3.20+, компилятор C++17 для x64 и Python 3.9+ для CTest. В Linux нужны POSIX-потоки, заголовки и библиотека OpenSSL Crypto, а также статические системные библиотеки для отдельных адаптеров. В Windows используется компилятор MSVC и Windows SDK. Поставка содержит ядра, рабочие адаптеры и отдельные исполняемые файлы для испытаний потери ответа и остановки процесса.

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
cmake --install build --prefix .
```

В PowerShell среды разработчика MSVC x64 выполните следующие команды. Для нескольких установленных версий Visual Studio генератор можно выбрать явно.

```powershell
cmake -S . -B build-win -A x64
cmake --build build-win --config Release --parallel
ctest --test-dir build-win -C Release --output-on-failure
cmake --install build-win --config Release --prefix .
```

Приёмку можно повторить на готовых бинарниках. Для Windows укажите `bin/windows/aura.exe`. Сценарии магазина создают собственные временные проекты. Для команд проверки переносимого образа каталогу образа требуется право создавать файл блокировки.

```sh
python3 tests/shop_service.py bin/linux/aura
python3 tests/shop_author.py bin/linux/aura
python3 tests/service_stop.py bin/linux/aura
python3 tests/storefront.py
python3 tests/compare_platforms.py evidence
bin/linux/aura evidence/offline s-replay shop
bin/linux/aura evidence/upgrade/active-tip s-chain shop evidence/upgrade/archive-r1
```

## Точки входа

| Материал | Назначение |
| --- | --- |
| [Модель R1](demo/shop-r1.json), [модель R2](demo/shop-r2.json) | Типы, публичная граница, стратегия, схема порождения задач и контракт магазина |
| [Пустой шаблон](demo/shop-template.json), [задание](demo/shop-task.txt), [изменение требований](demo/shop-change.txt) | Исходные условия для автономной разработки |
| [Модель сервисов](src/service_model.cpp), [жизненный цикл](src/lifecycle.cpp), [исполнение](src/service_execute.cpp) | Статическая проверка схемы, очередь и история, управление работниками |
| [Декларация оплаты](demo/pay-manifest.json), [адаптер](adapters/payment.cpp), [протокол](PROTOCOL.md) | Формат вызова и ответа отдельного процесса |
| [CLI ядра](src/main.cpp), [брокер ИИ](src/development.cpp), [запуск демо](demo/shop.py) | Операции владельца, создание стратегии и авторизованный ввод ИИ |

Внешний платёж демонстрирует локальный реестр квитанций. Уведомления хранятся в состоянии магазина и доступны через CLI и локальную витрину. Витрина принимает HTTP-запросы только на этом компьютере. Публичный хостинг, банковское списание и почтовая доставка в этот выпуск не входят. Другие границы применимости и поведение при неопределённой оплате приведены в [архитектуре](ARCHITECTURE.md).
