import os
import sys
from docx import Document
from docxcompose.composer import Composer

# הגדרת שם הקובץ הסופי
OUTPUT_FILENAME = 'MERGED_RESULT.docx'

def merge_docs_in_current_folder():
    """
    סורק את התיקייה הנוכחית, מוצא את כל קבצי ה-DOCX ומאחד אותם.
    """
    
    # 1. קבלת רשימת הקבצים בתיקייה הנוכחית
    # os.getcwd() = Get Current Working Directory
    current_folder = os.getcwd()
    print(f"📂 סורק קבצים בתיקייה: {current_folder}")

    # יצירת רשימה של כל קבצי ה-docx
    # אנו מסננים קבצים זמניים של וורד (שמתחילים ב-~$) כדי למנוע שגיאות
    files = [f for f in os.listdir(current_folder) 
             if f.endswith('.docx') 
             and not f.startswith('~$')
             and f != OUTPUT_FILENAME] # לא לכלול את הקובץ הסופי אם הוא כבר קיים

    # 2. מיון הקבצים
    # חשוב מאוד! המחשב יאחד את הקבצים לפי סדר אלפביתי.
    # המלצה: תן לקבצים שמות כמו '01_Intro.docx', '02_Chapter1.docx'
    files.sort()

    if not files:
        print("❌ לא נמצאו קבצי Word (.docx) בתיקייה זו.")
        input("לחץ Enter ליציאה...") # השהייה כדי שהחלון לא ייסגר מיד
        return

    print(f"✅ נמצאו {len(files)} קבצים לאיחוד:")
    for f in files:
        print(f"   - {f}")

    try:
        # 3. יצירת בסיס מהקובץ הראשון
        print("\n⏳ מתחיל בתהליך האיחוד...")
        master_doc = Document(files[0])
        composer = Composer(master_doc)

        # 4. לולאה על שאר הקבצים
        for i, filename in enumerate(files[1:], start=1):
            print(f"   ...מוסיף את: {filename}")
            doc_to_append = Document(filename)
            
            # הוספת מעבר עמוד בין הקבצים (כדי שלא יידבקו)
            master_doc.add_page_break()
            
            # האיחוד בפועל
            composer.append(doc_to_append)

        # 5. שמירה
        composer.save(OUTPUT_FILENAME)
        print(f"\n🎉 הושלם בהצלחה! הקובץ החדש נוצר: {OUTPUT_FILENAME}")
        
    except Exception as e:
        print(f"\n❌ שגיאה: {str(e)}")
        print("וודא ששום קובץ Word לא פתוח כרגע בתוכנה אחרת.")

    # השהייה בסוף כדי שתוכל לראות את התוצאה לפני שהחלון נסגר
    input("\nלחץ Enter כדי לסגור את החלון...")

if __name__ == "__main__":
    merge_docs_in_current_folder()