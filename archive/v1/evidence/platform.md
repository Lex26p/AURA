# Проверка нативной поставки AURA V1

Выполнено 2026-11-18 13:22:01 UTC. ОС Microsoft Windows 10.0.26200, архитектура X64, файловая система временного каталога NTFS.

В пустую временную папку скопированы три файла — aura.exe, warehouse-c1.aurc, warehouse-r1.aurm. Каждый вызов EXE запущен отдельным процессом из этой папки. Окружение дочернего процесса содержало только PATH=C:\WINDOWS\System32, SystemRoot, TEMP и TMP. В проверке использована рабочая установка Windows. Запуск в отдельном чистом образе ОС не проверялся.

SHA-256 проверенного файла — A577FBA468551D49AAC31F02F598D2551FE3ED9F2AEDABA30EA2B264C18DD43D. Список прямых импортов в [карте образа](../bin/aura.map.json) совпал с результатом dumpbin /dependents на копии EXE — bcrypt.dll, KERNEL32.dll. PowerShell и dumpbin использованы испытательным стендом. Копия ядра загрузила модель и сохранила переход через системный загрузчик Windows.

## Наблюдения

В отдельных копиях project.aura изменён один бит последнего байта и удалён последний байт соответственно. В обоих случаях команда вернула ошибку, а SHA-256 повреждённого файла до и после открытия совпал. Затем стенд открыл writer.lock исходной тестовой копии с запретом совместного доступа. Параллельный процесс получил отказ до изменения состояния. После освобождения дескриптора восстановились позиция 1 и остаток 1. Для ошибки блокировки ниже приведена постоянная часть диагностического сообщения.

SHA-256 исходного образа до и после этих проверок — 9275351BA3307F418E3FA7789563E1EDD11C601D50B16C0696AF7FFF3F552E6F.

## Команды и фактические ответы

~~~text
aura.exe project init warehouse-r1.aurm warehouse-c1.aurc
exit=0  accepted revision=R1
valid states=3 edges=9 profile=1 model=9fd8aece35e757c83d8f18c0727f6c33de3bf98974f3ea6cb55f407af5b5397b contract=76f291171d8263ab793c0ee687ba50409cd1af856b583e5f497c600a10879e35
aura.exe project start sample R1
exit=0  started run=sample revision=R1
aura.exe project step sample R1 1 0
exit=0  position=1 event=0 output=1 state=1
aura.exe project status sample
exit=0  revision=R1 position=1 state=1 profile=1
aura.exe corrupt status sample
exit=1  error: project image checksum mismatch
aura.exe truncated status sample
exit=1  error: project image length mismatch
aura.exe project step sample R1 2 0
exit=1  acquire exclusive project guard
aura.exe project status sample
exit=0  revision=R1 position=1 state=1 profile=1
~~~
