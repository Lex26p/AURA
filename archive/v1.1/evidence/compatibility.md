# Совместимость с поставкой AURA V1.0

Дата UTC — 2026-11-18 13:43:38Z
Образ проекта Warehouse из задания № 007 имеет SHA-256 858E44F41D4BA4A9F40472A777DBAF058C245FD28055415B9FF6A3C42B8D8C2A.
Ядро V1.0 имеет SHA-256 A577FBA468551D49AAC31F02F598D2551FE3ED9F2AEDABA30EA2B264C18DD43D. Ядро V1.1 имеет SHA-256 E963C47387B7749185DCEE01B8D2C7F47BDB09581E7154F60C39D276752E3C5B.

## Проверенные свойства

1. Два ядра дали одинаковые ответы повтора reference, resume и revised, по шесть шагов каждого прогона. Совпали все шесть пар наблюдений при сравнении R1 и R2. V1.1 дополнительно указала происхождение числовой границы. SHA-256 обеих прочитанных копий совпал с архивом.
2. После одинакового седьмого шага движки записали побайтно одинаковые староформатные образы с SHA-256 52578D87B9635350E776A597F29E2AD56B1FCC7BEFC492BAA87EF7EEC38FAF21. Ядро V1.0 затем пересчитало все семь шагов именно из образа, записанного V1.1.
3. Просмотр аннотации R2 сохранил исходный образ. Явное согласование создало дочернюю ревизию Declared. Старое ядро отклонило образ с новым заголовком, оставив его байты целыми. Новое ядро повторило прежние reference, resume и revised по исходным R1/R2.

## Фактические команды и ответы

Имена v10, v11 и annotated обозначают три независимые рабочие копии исходного образа.

~~~text
V1.0 v10 replay reference  [exit=0]
match count=6 revision=R1 profile=1
V1.1 v11 replay reference  [exit=0]
match count=6 revision=R1 profile=1
V1.0 v10 replay resume  [exit=0]
match count=6 revision=R1 profile=1
V1.1 v11 replay resume  [exit=0]
match count=6 revision=R1 profile=1
V1.0 v10 replay revised  [exit=0]
match count=6 revision=R2 profile=1
V1.1 v11 replay revised  [exit=0]
match count=6 revision=R2 profile=1
V1.0 v10 compare R1 R2 <v1>\fixtures\inputs.txt  [exit=0]
position=1 left=1,1 right=1,1 different=0
position=2 left=0,1 right=1,0 different=1
position=3 left=1,2 right=1,1 different=1
position=4 left=0,2 right=1,2 different=1
position=5 left=2,0 right=2,0 different=0
position=6 left=0,0 right=0,0 different=0
differences=3 first=2 final=0,0
V1.1 v11 compare R1 R2 <v1>\fixtures\inputs.txt  [exit=0]
comparison=legacy-lineage meanings=undeclared
position=1 left=1,1 right=1,1 different=0
position=2 left=0,1 right=1,0 different=1
position=3 left=1,2 right=1,1 different=1
position=4 left=0,2 right=1,2 different=1
position=5 left=2,0 right=2,0 different=0
position=6 left=0,0 right=0,0 different=0
differences=3 first=2 final=0,0
V1.0 v10 step resume R1 7 0  [exit=0]
position=7 event=0 output=1 state=1
V1.1 v11 step resume R1 7 0  [exit=0]
position=7 event=0 output=1 state=1
V1.0 v11 replay resume  [exit=0]
match count=7 revision=R1 profile=1
V1.0 annotated inspect R2  [exit=0]
profile=1 revision=R2 parent=R1 initial=0
Q=0,1,2 E=0,1,2 O=0,1,2 initial=0
S 0 0 1 1
S 0 1 0 0
S 0 2 0 0
S 1 0 1 2
S 1 1 1 0
S 1 2 1 0
S 2 0 0 2
S 2 1 1 1
S 2 2 2 0
allowed-initial=0
C 0 0 1 1
C 0 1 0 0
C 0 2 0 0
C 1 0 1 2
C 1 1 1 0
C 1 2 1 0
C 2 0 0 2
C 2 1 1 1
C 2 2 2 0
valid states=3 edges=9 profile=1 model=91c6dd2b0ce6bf5e4926d2f44da6bddbff71d300c46eb91fea7cee0d5be2f8c8 contract=df137bf1ece8d0a264a6d8c64d3f6f78cbd142c37bcd8e9fccee5a465471eec2 candidate=good task=fill base=R1 revision=R2
V1.1 annotated boundary-review R2 Declared <temp>\warehouse-r2-declared.aurm <v1>\fixtures\warehouse-c2.aurc  [exit=0]
AURA boundary review 1
base=R2
old-format=1 old-boundary=24ba6d42b7c1f70276269b896adabbda67966849c0d590a66cee3210608684f4 old-model=91c6dd2b0ce6bf5e4926d2f44da6bddbff71d300c46eb91fea7cee0d5be2f8c8 old-contract=df137bf1ece8d0a264a6d8c64d3f6f78cbd142c37bcd8e9fccee5a465471eec2
new-format=2 new-boundary=81c95770537c75ee0455acd67e49096820feccb3b6ef6fd95d041021908cc203 new-model=4184910757d9a1de76c1e8eac592afec34fa50090fa57952571b54367d48d5b7 new-contract=df137bf1ece8d0a264a6d8c64d3f6f78cbd142c37bcd8e9fccee5a465471eec2
legacy-meanings=undeclared
Q 0 old: undeclared
Q 0 new: key=warehouse.stock.empty description="Склад пуст. Остаток — 0 единиц товара при вместимости 2 единицы."
Q 1 old: undeclared
Q 1 new: key=warehouse.stock.one description="На складе 1 единица товара из 2 возможных."
Q 2 old: undeclared
Q 2 new: key=warehouse.stock.full description="Склад заполнен. Остаток — 2 единицы товара."
E 0 old: undeclared
E 0 new: key=warehouse.restock.one description="Поступление: принять на склад одну единицу товара при наличии места."
E 1 old: undeclared
E 1 new: key=warehouse.withdraw.one description="Заявка на выдачу одной единицы товара со склада."
E 2 old: undeclared
E 2 new: key=warehouse.withdraw.two description="Заявка на выдачу двух единиц товара со склада."
O 0 old: undeclared
O 0 new: key=warehouse.processed.zero description="Фактически принято или выдано 0 единиц товара по текущей операции."
O 1 old: undeclared
O 1 new: key=warehouse.processed.one description="Фактически принята или выдана 1 единица товара по текущей операции."
O 2 old: undeclared
O 2 new: key=warehouse.processed.two description="Фактически приняты или выданы 2 единицы товара по текущей операции."
contract-tuples=unchanged
target=Declared
valid states=3 edges=9 profile=1 model=4184910757d9a1de76c1e8eac592afec34fa50090fa57952571b54367d48d5b7 contract=df137bf1ece8d0a264a6d8c64d3f6f78cbd142c37bcd8e9fccee5a465471eec2
approval=f7aeb264eb09ff988151f929a6b530ee14bae450c07121f93c698cfe16b64c7b
V1.1 annotated boundary-approve R2 Declared <temp>\warehouse-r2-declared.aurm <v1>\fixtures\warehouse-c2.aurc f7aeb264eb09ff988151f929a6b530ee14bae450c07121f93c698cfe16b64c7b  [exit=0]
accepted revision=Declared parent=R2 approval=f7aeb264eb09ff988151f929a6b530ee14bae450c07121f93c698cfe16b64c7b
valid states=3 edges=9 profile=1 model=4184910757d9a1de76c1e8eac592afec34fa50090fa57952571b54367d48d5b7 contract=df137bf1ece8d0a264a6d8c64d3f6f78cbd142c37bcd8e9fccee5a465471eec2
V1.1 annotated head  [exit=0]
head=Declared
V1.1 annotated replay reference  [exit=0]
match count=6 revision=R1 profile=1
V1.1 annotated replay resume  [exit=0]
match count=6 revision=R1 profile=1
V1.1 annotated replay revised  [exit=0]
match count=6 revision=R2 profile=1
V1.0 annotated head  [exit=1]
error: unknown project image format
~~~
