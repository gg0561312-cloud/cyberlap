import os
from flask import Flask, render_template

app = Flask(__name__)

# ============ إعدادات المكتبة (عدّلها هنا) ============
LIBRARY = {
    "name": "مكتبة مزايا",
    "slogan": "نتميز لأجلكم",
    "about": "مكتبة مزايا متخصصة في الأدوات المدرسية والمكتبية، والمباخر، والهدايا والإطارات المميزة. "
             "نختار منتجاتنا بعناية لتناسب الطلاب والمكاتب والمناسبات الخاصة.",
    "phone": "773032260",
    "whatsapp": "967773032260",          # بالصيغة الدولية بدون + أو أصفار
    "address": "اكتب عنوان المكتبة هنا",
    "hours": [
        ("السبت – الخميس", "8:00 ص – 10:00 م"),   # عدّل الساعات حسب الواقع
        ("الجمعة", "4:00 م – 10:00 م"),
    ],
    "currency": "ريال يمني",
}

CATEGORIES = [
    {"id": "school",  "name": "الأدوات المدرسية والمكتبية"},
    {"id": "incense", "name": "المباخر"},
    {"id": "gifts",   "name": "الهدايا والإطارات"},
]

# ============ المنتجات (الصور داخل static/images/) ============
# price = 0 يعني: "السعر عند الطلب". غيّر الأرقام متى شئت.
PRODUCTS = [
    {"id": 1, "name": "حافظات أوراق ملونة LAV-OPEN PANDING FILE", "category": "school",
     "description": "حافظات أوراق عملية بألوان متعددة، تحفظ المستندات والمذكرات مرتبة وسهلة الاستخراج.",
     "price": 0, "image": "item1.jpg"},
    {"id": 2, "name": "شريط لاصق شفاف SUPER MAAS", "category": "school",
     "description": "شريط لاصق شفاف مقاس 24 وجهينMM*1M*2MM، مناسب للتغليف والمكتب والأعمال المدرسية.",
     "price": 0, "image": "item2.jpg"},
    {"id": 3, "name": "مبخرة زجاجية وذهبية بأحجار لامعة", "category": "incense",
     "description": "مبخرة زجاجية بتفاصيل ذهبية وأحجار لامعة تضفي لمسة فخمة على المجلس.",
     "price": 0, "image": "item3.jpg"},
    {"id": 4, "name": "مبخرة زجاجية مضلعة بقاعدة مربعة", "category": "incense",
     "description": "مبخرة زجاجية بتصميم مضلع وقاعدة مربعة ثابتة وأنيقة.",
     "price": 0, "image": "item4.jpg"},
    {"id": 5, "name": "مبخرة زجاجية مخصصة للأسماء (صالح ووفاء)", "category": "incense",
     "description": "مبخرة زجاجية تُكتب عليها الأسماء، مثل «صالح ووفاء»، وتصلح هدية للمناسبات والأعراس.",
     "price": 0, "image": "item5.jpg"},
    {"id": 6, "name": "مبخرة مكعبة رخامية بيضاء بوعاء ذهبي", "category": "incense",
     "description": "مبخرة مكعبة بمظهر الرخام الأبيض مع وعاء ذهبي للبخور.",
     "price": 0, "image": "item6.jpg"},
    {"id": 7, "name": "مبخرة كهربائية ذهبية مزخرفة بالنقوش", "category": "incense",
     "description": "مبخرة كهربائية ذهبية بنقوش مزخرفة، تعمل بالكهرباء وتغنيك عن الفحم.",
     "price": 0, "image": "item7.jpg"},
    {"id": 8, "name": "مبخرة كهربائية ذهبية بسيطة بقاعدة متدرجة", "category": "incense",
     "description": "مبخرة كهربائية ذهبية بتصميم بسيط وقاعدة متدرجة، مناسبة للاستخدام اليومي.",
     "price": 0, "image": "item8.jpg"},
    {"id": 9, "name": "إطار هدايا بيضاوي بتفاصيل ذهبية وورود وخواتم", "category": "gifts",
     "description": "إطار بيضاوي بتفاصيل ذهبية مع ورود وخواتم، هدية مميزة لحفلات الخطوبة والزواج.",
     "price": 0, "image": "item9.jpg"},
    {"id": 10, "name": "إطار هدايا مستطيل بتفاصيل ذهبية وعبارة Best wishes", "category": "gifts",
     "description": "إطار مستطيل بتفاصيل ذهبية وعبارة Best wishes، يناسب مختلف المناسبات.",
     "price": 0, "image": "item10.jpg"},
]


@app.route("/")
def index():
    return render_template("index.html", lib=LIBRARY, categories=CATEGORIES, products=PRODUCTS)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
