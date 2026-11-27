# AURA V1.5 · Linux x86_64

Порт исполняет модель **AURA14** и открывает образы проектов V1.4 напрямую. Поставляемый [исполняемый файл](bin/aura) собран GCC 15.2 в WSL2 Ubuntu 26.04.1 LTS. Он прошёл исходные испытания вместе со второй сборкой на Clang 21.1.8. [Результаты](evidence/RESULTS.md) · [Изменения, системные зависимости и ограничения](PORTING.md)

## Запустить готовое ядро

В архиве верхний каталог называется `aura-linux-1.5`. В нём расположены Linux-порт `v1.5` и эталонная поставка `v1.4` с общими исходниками, тестовыми данными и Windows PE для отдельного сравнительного опыта. Из рабочей копии Windows можно распаковать архив прямо на родную файловую систему Ubuntu. Команды в этом документе предназначены для Bash внутри WSL.

```bash
cd "$HOME"
tar -xzf /mnt/c/Projects/AURA/v1.5/dist/aura-v1.5-linux-x86_64.tar.gz
cd aura-linux-1.5
./v1.5/bin/aura --help
sha256sum v1.5/bin/aura
```

SHA-256 поставляемого ELF — `e398b32aeefaec7a3dfde9cc88e7b3bf5c63fe53d9628aedb58debbaf0439bf0`. Для запуска нужны стандартные библиотеки этой Ubuntu и `libcrypto.so.3`. Полный результат `ldd` и прямые зависимости ELF записаны отдельно. [Свойства бинарника](evidence/environment.txt)

## Выполнить три демонстрации

Из каталога с `v1.4` и `v1.5` выполните команды ниже. Каждая команда запускает новый процесс ядра. Хранилище создаётся в домашнем каталоге Ubuntu.

```bash
aura=./v1.5/bin/aura
project=$(mktemp -d "$HOME/aura-project.XXXXXXXX")
"$aura" "$project" verify v1.4/demo/warehouse.json
"$aura" "$project" init v1.4/demo/warehouse.json
for run in inventory orders numbers; do
    "$aura" "$project" start "$run" R1
    "$aura" "$project" batch "$run" "v1.4/demo/$run.json" 1
    "$aura" "$project" replay "$run"
done
"$aura" "$project" state orders
```

Последние ответы — **8** единиц остатка, **170** единиц стоимости заказа и **1010** для числового списка. При повторе `batch` исходная позиция `1` позволяет получить прежний результат без повторного применения операций. `replay` независимо пересчитывает квитанции из исходного состояния.

## Собрать из исходников

Нужны Linux x86_64, компилятор C++17, CMake, Ninja и заголовки OpenSSL (`libssl-dev` в Ubuntu). Python 3 используется тестами. Эти инструменты присутствовали в проверенной среде. Сборка ниже создаёт ELF без тестового инструментария.

```bash
build="$HOME/build-aura15"
cmake -S v1.5 -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_CXX_COMPILER=g++ -DBUILD_TESTING=OFF
cmake --build "$build" --parallel
"$build/aura" --help
```

Для сборки Clang в проверенной Ubuntu используйте отдельный каталог. Clang по умолчанию нашёл неполную установку GCC 16. Флаг ниже выбирает установленную стандартную библиотеку GCC 15.

```bash
gccdir=$(dirname "$(g++ -print-libgcc-file-name)")
CXXFLAGS="--gcc-install-dir=$gccdir" cmake -S v1.5 -B "$HOME/build-aura15-clang" \
    -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=clang++ -DBUILD_TESTING=OFF
cmake --build "$HOME/build-aura15-clang" --parallel
```

## Повторить полный набор тестов

Тесту архивных ревизий требуется Linux PowerShell 7.4 или новее. Для приёмки использован официальный переносимый PowerShell 7.4.13, проверенный по SHA-256 и распакованный в пользовательский каталог сборки. Он требуется только для исходных сценариев PowerShell. [Релиз и контрольные суммы](https://github.com/PowerShell/PowerShell/releases/tag/v7.4.13)

При установленном `pwsh` выполните следующее. При переносимой установке укажите полный путь к её `pwsh` вместо результата `command -v`. Восстановление испытывается на файловой системе `TMPDIR`. На этой машине `/tmp` находится в памяти, поэтому используется каталог на ext4.

```bash
build="$HOME/build-aura15-tests"
export TMPDIR="$build/tmp"
mkdir -p "$TMPDIR"
cmake -S v1.5 -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_CXX_COMPILER=g++ -DAURA_REQUIRE_PWSH_TESTS=ON \
      -DAURA_PWSH="$(command -v pwsh)"
cmake --build "$build" --parallel
ctest --test-dir "$build" --output-on-failure -V
```

Полный режим запускает восемь групп. Без PowerShell CMake по умолчанию подключает три нативные группы. Параметр `AURA_REQUIRE_PWSH_TESTS=ON` делает отсутствие оригинальных сценариев ошибкой конфигурации.

Отдельная проверка Windows ↔ Linux использует WSL interop и исходный Windows PE как эталон. В общей рабочей копии команду можно выполнить из `/mnt/c/Projects/AURA`. Эталонный PE также находится в архиве под `v1.4/bin/aura.exe`. Для опыта нужен доступ Windows к этому файлу и к передаваемым входам.

```bash
python3 v1.5/tests/windows_parity.py "$build/aura" \
    --pe /mnt/c/Projects/AURA/v1.4/bin/aura.exe --windows-tmp /mnt/c/Projects/AURA/v1.5
```

Для передачи программы между ОС завершите запись и перенесите **закрытый файл `project.aura`**. Следующая платформа создаст свой `writer.lock`. Для одновременного доступа обеих ОС потребовался бы общий протокол блокировки. [Протокол передачи в обе стороны](evidence/windows-parity.txt)
