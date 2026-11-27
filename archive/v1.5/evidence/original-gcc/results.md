# AURA V1.4 — результаты приёмки

Фактический запуск в UTC 2026-11-19 13:05:39Z. Система Unix 6.18.40.1, X64. PowerShell 7.4.13.

SHA-256 ядра — E398B32AEEFAEC7A3DFDE9CC88E7B3BF5C63FE53D9628AEDB58DEBBAF0439BF0.
SHA-256 приложения — 56B27E0BE9043EFD21C8B10F4A128EDBD0C3697EB556D308D3540B19E6762429.

| Критерий | Итог | Наблюдение |
| --- | --- | --- |
| 1 | PASS | Новая карточка sku-3911690e15004e0c9c0949de182fa90a создана, отредактирована и найдена по категории с ценой 13. |
| 2 | PASS | После загрузки модели сгенерированы 128 идентификаторов. Проверены каждый остаток и сумма 8256. |
| 3 | PASS | Две строки одного товара проверены совместно. Отказ сохранил заказ и запас. После поставки сумма 91, остаток 1. Для [-2,0,78,3] расчёт дал 6093. |
| 4 | PASS | Клиент AI Development Core добавил Analytics.square и включил вызов в Analytics.score через открытый сеанс. Исходная ревизия осталась доступна. |
| 5 | PASS | Контракт отверг сложение y+y. Контрпример [-3,0,2,5] дал 14 при требовании 29. |
| 6 | PASS | Независимая Validation проверила исправление до допуска R2. Отдельно отклонены неверный тип результата и отсутствие каталога событий. |
| 7 | PASS | Повтор воспроизвёл 12 событий, включая оба отказа и ответы. Два отдельных запуска одинаковой серии из 257 событий дали побайтно одинаковое состояние. |
| 8 | PASS | Новый процесс считал сохранённый заказ на 91 и остаток 1, выдал последнюю единицу. При остановке процесса до и после публикации повтор команды провёл поступление пяти единиц ровно один раз. В журнале 15 событий. |

Тест 4 проверяет возможности интерфейса программируемым клиентом. Для фактического сеанса ИИ сохранено отдельное свидетельство.

## Вердикт исходной модели

~~~text
STRUCTURE=PASS
TYPES=PASS
PROVED preserves event="score" field="products"
PROVED preserves event="find" field="orders"
UNKNOWN business correctness outside proven properties and supplied traces
SCENARIOS=PASS cases=5 steps=37
~~~

## Первый расходящийся шаг кандидата

~~~text
STRUCTURE=PASS
TYPES=PASS
PROVED preserves event="score" field="products"
PROVED preserves event="find" field="orders"
UNKNOWN business correctness outside proven properties and supplied traces
SCENARIOS=FAIL case="positive-square-reduction" step=1 event="score" input=[-3,0,2,5] expected=29 actual=14

REJECTED
~~~

Полный журнал коротких ответов и хеши больших выдач доступны в [протоколе испытаний](transcript.txt).
