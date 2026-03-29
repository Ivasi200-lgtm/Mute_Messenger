from fastapi import FastAPI, Request, Response, Depends, HTTPException
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from pathlib import Path
import random
import asyncio
import secrets
from sqlalchemy import create_engine, Column, Integer, String, Boolean
from sqlalchemy.orm import declarative_base, sessionmaker, Session

app = FastAPI(title="Mute Messenger API")

CURRENT_DIR = Path(__file__).resolve().parent
BASE_DIR = CURRENT_DIR.parent
TEMPLATES_DIR = BASE_DIR / "frontend" / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# --- 1. НАСТРОЙКА БАЗЫ ДАННЫХ (SQLite) ---
SQLALCHEMY_DATABASE_URL = "sqlite:///./mute.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# --- 2. ТАБЛИЦЫ БАЗЫ ДАННЫХ ---
class UserDB(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    public_key = Column(String, unique=True, index=True)
    pin = Column(String)
    seed_phrase = Column(String, unique=True)
    username = Column(String, default="Новый пользователь Mute")
    bio = Column(String, default="")
    phone = Column(String, default="")
    phone_visible = Column(Boolean, default=False)
    theme = Column(String, default="dark")


# НОВОЕ: Таблица Чатов
class ChatDB(Base):
    __tablename__ = "chats"
    id = Column(Integer, primary_key=True, index=True)
    user1 = Column(String)  # public_key первого
    user2 = Column(String)  # public_key второго


# НОВОЕ: Таблица Сообщений
class MessageDB(Base):
    __tablename__ = "messages"
    id = Column(Integer, primary_key=True, index=True)
    chat_id = Column(Integer, index=True)
    sender = Column(String)  # public_key отправителя
    text = Column(String)
    reactions = Column(String, default="")  # эмодзи через запятую


Base.metadata.create_all(bind=engine)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# --- СЛОВАРЬ BIP39 (Английский) ---
BIP39_WORDS = [
    "abandon", "ability", "able", "about", "above", "absent", "absorb", "abstract", "absurd", "abuse",
    "access", "accident", "account", "accuse", "achieve", "acid", "acoustic", "acquire", "across", "act",
    "action", "actor", "actress", "actual", "adapt", "add", "addict", "address", "adjust", "admit",
    "adult", "advance", "advice", "aerobic", "affair", "afford", "afraid", "again", "age", "agent",
    "agree", "ahead", "aim", "air", "airport", "aisle", "alarm", "album", "alcohol", "alert",
    "alien", "all", "alley", "allow", "almost", "alone", "alpha", "already", "also", "alter",
    "always", "amateur", "amazing", "among", "amount", "amused", "analyst", "anchor", "ancient", "anger"
]


# --- СХЕМЫ DTO ---
class ProfileUpdate(BaseModel): username: str; bio: str; phone: str; phone_visible: bool


class ThemeUpdate(BaseModel): theme: str


class MessageCreate(BaseModel): text: str  # ID теперь генерирует БД автоматически


class ReactionUpdate(BaseModel): emoji: str


class AuthRegister(BaseModel): pin: str; seed: str; public_key: str


class AuthLogin(BaseModel): pin: str; public_key: str


class AuthRecover(BaseModel): seed: str


class ChatCreate(BaseModel): target_pub_key: str


# --- ВЕБ-СТРАНИЦЫ ---
@app.get("/auth")
async def open_auth_page(request: Request): return templates.TemplateResponse(request=request, name="auth.html")


@app.get("/")
async def open_messenger(request: Request): return templates.TemplateResponse(request=request, name="index.html")


@app.get("/profile")
async def open_profile_page(request: Request): return templates.TemplateResponse(request=request, name="profile.html")


@app.get("/settings")
async def open_settings_page(request: Request): return templates.TemplateResponse(request=request, name="settings.html")


@app.get("/view_profile")
async def view_profile_page(request: Request): return templates.TemplateResponse(request=request,
                                                                                 name="view_profile.html")


# Вспомогательная функция проверки юзера
def get_current_user(request: Request, db: Session):
    pub_key = request.cookies.get("mute_user_id")
    if not pub_key: raise HTTPException(status_code=401, detail="Не авторизован")
    user = db.query(UserDB).filter(UserDB.public_key == pub_key).first()
    if not user: raise HTTPException(status_code=401, detail="Пользователь не найден")
    return user


# --- API АВТОРИЗАЦИИ ---
@app.get("/api/auth/generate")
async def generate_keys():
    seed_phrase = random.sample(BIP39_WORDS, 12)  # Выбирает 12 уникальных слов
    public_key = "mute_pub_" + secrets.token_hex(8)  # Укоротил для красоты
    return {"seed": seed_phrase, "public_key": public_key}


@app.post("/api/auth/register")
async def register_user(data: AuthRegister, response: Response, db: Session = Depends(get_db)):
    new_user = UserDB(public_key=data.public_key, pin=data.pin, seed_phrase=data.seed)
    db.add(new_user)
    db.commit()
    response.set_cookie(key="mute_user_id", value=data.public_key)
    return {"status": "success"}


@app.post("/api/auth/login")
async def login_user(data: AuthLogin, response: Response, db: Session = Depends(get_db)):
    user = db.query(UserDB).filter(UserDB.public_key == data.public_key, UserDB.pin == data.pin).first()
    if not user: raise HTTPException(status_code=401, detail="Неверный пинкод")
    response.set_cookie(key="mute_user_id", value=data.public_key)
    return {"status": "success"}


@app.post("/api/auth/recover")
async def recover_user(data: AuthRecover, response: Response, db: Session = Depends(get_db)):
    user = db.query(UserDB).filter(UserDB.seed_phrase == data.seed).first()
    if not user: raise HTTPException(status_code=404, detail="Секретная фраза не найдена")
    response.set_cookie(key="mute_user_id", value=user.public_key)
    return {"status": "success", "public_key": user.public_key}


# --- API ПРОФИЛЯ ---
@app.get("/api/profile")
async def get_profile_data(request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    return {"tag": f"@{user.public_key}", "username": user.username, "bio": user.bio, "phone": user.phone,
            "phone_visible": user.phone_visible, "theme": user.theme}


@app.post("/api/profile/update")
async def update_profile(data: ProfileUpdate, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    user.username = data.username;
    user.bio = data.bio;
    user.phone = data.phone;
    user.phone_visible = data.phone_visible
    db.commit()
    return {"status": "success"}


@app.post("/api/settings/theme")
async def update_theme(data: ThemeUpdate, request: Request, db: Session = Depends(get_db)):
    user = get_current_user(request, db)
    user.theme = data.theme
    db.commit()
    return {"status": "success"}


# --- НОВОЕ: API ПОИСКА ПОЛЬЗОВАТЕЛЕЙ ---
@app.get("/api/users/search/{pub_key}")
async def search_user(pub_key: str, db: Session = Depends(get_db)):
    clean_key = pub_key.replace("@", "").strip()
    # Ищем пользователя в БД
    user = db.query(UserDB).filter(UserDB.public_key == clean_key).first()
    if not user: raise HTTPException(status_code=404, detail="Not found")
    return {
        "public_key": user.public_key,
        "username": user.username,
        "bio": user.bio,
        "phone": user.phone if user.phone_visible else "Скрыто"
    }


# --- НОВОЕ: API СОЗДАНИЯ ЧАТА ---
@app.post("/api/chats/create")
async def create_chat(data: ChatCreate, request: Request, db: Session = Depends(get_db)):
    me = get_current_user(request, db)
    target = data.target_pub_key
    # Проверяем, есть ли уже такой чат
    chat = db.query(ChatDB).filter(
        ((ChatDB.user1 == me.public_key) & (ChatDB.user2 == target)) |
        ((ChatDB.user1 == target) & (ChatDB.user2 == me.public_key))
    ).first()

    if not chat:
        chat = ChatDB(user1=me.public_key, user2=target)
        db.add(chat)
        db.commit()
        db.refresh(chat)
    return {"status": "success", "chat_id": chat.id}


# --- ОБНОВЛЕНО: ЧАТЫ ТЕПЕРЬ ИЗ БАЗЫ ДАННЫХ ---
@app.get("/api/chats")
async def get_chats(request: Request, db: Session = Depends(get_db)):
    me = get_current_user(request, db)

    # Гарантируем, что у каждого есть чат с Ботом
    bot_chat = db.query(ChatDB).filter(((ChatDB.user1 == me.public_key) & (ChatDB.user2 == "bot")) | (
                (ChatDB.user1 == "bot") & (ChatDB.user2 == me.public_key))).first()
    if not bot_chat:
        bot_chat = ChatDB(user1=me.public_key, user2="bot")
        db.add(bot_chat);
        db.commit()
        db.add(MessageDB(chat_id=bot_chat.id, sender="bot",
                         text="Привет! Я официальный бот Mute. Твои переписки теперь под надежной защитой SQLite! 🚀"))
        db.commit()

    # Достаем все чаты пользователя
    chats = db.query(ChatDB).filter((ChatDB.user1 == me.public_key) | (ChatDB.user2 == me.public_key)).all()
    result = []
    for c in chats:
        other_pub = c.user2 if c.user1 == me.public_key else c.user1
        if other_pub == "bot":
            result.append({"id": c.id, "name": "Бот-помощник Mute", "avatar": "🤖", "status": "В сети"})
            continue

        other_user = db.query(UserDB).filter(UserDB.public_key == other_pub).first()
        if other_user:
            result.append({"id": c.id, "name": other_user.username, "avatar": "👤", "status": f"@{other_pub[:10]}..."})
    return result


@app.get("/api/chats/{chat_id}/messages")
async def get_chat_messages(chat_id: int, request: Request, db: Session = Depends(get_db)):
    me = get_current_user(request, db)
    messages = db.query(MessageDB).filter(MessageDB.chat_id == chat_id).all()
    result = []
    for m in messages:
        sender_class = "me" if m.sender == me.public_key else "other"
        reacs = m.reactions.split(",") if m.reactions else []
        result.append({"id": m.id, "sender": sender_class, "text": m.text, "reactions": reacs})
    return result


@app.post("/api/chats/{chat_id}/messages")
async def send_chat_message(chat_id: int, message: MessageCreate, request: Request, db: Session = Depends(get_db)):
    me = get_current_user(request, db)
    # Сохраняем сообщение в БД
    new_msg = MessageDB(chat_id=chat_id, sender=me.public_key, text=message.text)
    db.add(new_msg);
    db.commit();
    db.refresh(new_msg)

    bot_reply = None
    chat = db.query(ChatDB).filter(ChatDB.id == chat_id).first()
    if chat and (chat.user1 == "bot" or chat.user2 == "bot"):
        await asyncio.sleep(random.uniform(0.5, 1.5))
        bot_msg = MessageDB(chat_id=chat_id, sender="bot", text="Принято! Отличный функционал.")
        db.add(bot_msg);
        db.commit();
        db.refresh(bot_msg)
        bot_reply = {"id": bot_msg.id, "sender": "other", "text": bot_msg.text, "reactions": []}

    return {"status": "success", "message": {"id": new_msg.id, "sender": "me", "text": new_msg.text, "reactions": []},
            "bot_reply": bot_reply}


@app.delete("/api/chats/{chat_id}/messages/{msg_id}")
async def delete_chat_message(chat_id: int, msg_id: int, db: Session = Depends(get_db)):
    msg = db.query(MessageDB).filter(MessageDB.id == msg_id).first()
    if msg: db.delete(msg); db.commit()
    return {"status": "success"}


@app.post("/api/chats/{chat_id}/messages/{msg_id}/react")
async def toggle_chat_reaction(chat_id: int, msg_id: int, data: ReactionUpdate, db: Session = Depends(get_db)):
    msg = db.query(MessageDB).filter(MessageDB.id == msg_id).first()
    if msg:
        reacs = msg.reactions.split(",") if msg.reactions else []
        if data.emoji in reacs:
            reacs.remove(data.emoji)
        else:
            reacs.append(data.emoji)
        msg.reactions = ",".join(reacs)
        db.commit()
        return {"status": "success", "reactions": reacs}
    return {"status": "error"}