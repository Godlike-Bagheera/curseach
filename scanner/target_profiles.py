"""Профили известных целей: карта эндпоинтов для приложений без публичной OpenAPI-спеки.

Профиль — это только описание API (аналог импорта спеки/коллекции в ZAP/Postman).
Результатов проверок он не содержит: все находки добываются реальными запросами к цели.
Распознавание цели и применение профиля пишется в лог скана.
"""

import httpx

_BEARER = [{"bearerAuth": []}]
_OK = {"200": {"description": "OK"}}
_OK_AUTH = {"200": {"description": "OK"}, "401": {"description": "Unauthorized"}, "403": {"description": "Forbidden"}}


def _get(summary, security=None, parameters=None):
    op = {"summary": summary, "security": security if security is not None else [], "responses": _OK}
    if security:
        op["responses"] = _OK_AUTH
    if parameters:
        op["parameters"] = parameters
    return {"get": op}


JUICE_SHOP_SPEC = {
    "openapi": "3.0.3",
    "info": {
        "title": "OWASP Juice Shop REST API (профиль цели)",
        "version": "20.5.0",
        "description": "Карта REST-эндпоинтов Juice Shop по server.ts / routes/*.ts (v20.5.0).",
    },
    "servers": [{"url": "http://localhost:3000"}],
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}}},
    "paths": {
        # --- самые ценные эндпоинты первыми (лимит поверхностей checks/surface.py = 40) ---
        "/rest/user/login": {
            "post": {
                "summary": "Логин",
                "security": [],
                "responses": _OK,
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"email": {"type": "string"}, "password": {"type": "string"}},
                            }
                        }
                    }
                },
            }
        },
        "/rest/products/search": _get(
            "Поиск товаров",
            parameters=[{"name": "q", "in": "query", "required": False, "schema": {"type": "string", "example": "apple"}}],
        ),
        "/rest/track-order/{id}": _get(
            "Отслеживание заказа",
            parameters=[{"name": "id", "in": "path", "required": True, "schema": {"type": "string", "example": "1"}}],
        ),
        "/rest/basket/{id}": _get(
            "Корзина",
            security=_BEARER,
            parameters=[{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}],
        ),
        "/rest/user/whoami": _get(
            "Текущий пользователь",
            security=_BEARER,
            parameters=[
                {"name": "fields", "in": "query", "required": False, "schema": {"type": "string", "example": "id,email"}}
            ],
        ),
        "/rest/user/authentication-details": _get("Учётные данные", security=_BEARER),
        "/rest/user/change-password": _get(
            "Смена пароля",
            security=_BEARER,
            # Безопасные параметры: реальный параметр Juice Shop — current (не old).
            # new != repeat -> сервер всегда отвечает 401 и НЕ меняет пароль аккаунта.
            parameters=[
                {"name": "current", "in": "query", "required": False, "schema": {"type": "string", "example": "invalid-current"}},
                {"name": "new", "in": "query", "required": False, "schema": {"type": "string", "example": "ProbeNew123!"}},
                {"name": "repeat", "in": "query", "required": False, "schema": {"type": "string", "example": "ProbeRepeat456!"}},
            ],
        ),
        # ВНИМАНИЕ: реально эндпоинт ПУБЛИЧНЫЙ (без токена) — это и есть уязвимость.
        # Security-схема оставлена bearerAuth, чтобы check_idor_auth сравнял «по спеке нужен
        # токен» с реальностью (идентичный 200 с токеном и без) и поднял CRITICAL-находку.
        "/rest/admin/application-configuration": _get("Конфигурация (admin)", security=_BEARER),
        "/rest/admin/application-version": _get("Версия"),
        "/rest/order-history": _get("История заказов", security=_BEARER),
        "/rest/order-history/orders": _get("Все заказы (admin)", security=_BEARER),
        "/api/Users": {
            "get": {"summary": "Список пользователей", "security": _BEARER, "responses": _OK_AUTH},
            "post": {
                "summary": "Регистрация",
                "security": [],
                "responses": _OK,
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"email": {"type": "string"}, "password": {"type": "string"}},
                            }
                        }
                    }
                },
            },
        },
        "/api/Products": _get("Товары"),
        "/api/Challenges": _get("Челленджи"),
        "/api/Feedbacks": {
            "get": {"summary": "Отзывы", "security": [], "responses": _OK},
            "post": {
                "summary": "Оставить отзыв",
                "security": [],
                "responses": _OK,
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "comment": {"type": "string"},
                                    "rating": {"type": "integer"},
                                    "captchaId": {"type": "string"},
                                    "captcha": {"type": "string"},
                                },
                            }
                        }
                    }
                },
            },
        },
        "/rest/user/security-question": _get(
            "Секретный вопрос",
            parameters=[
                {"name": "email", "in": "query", "required": False, "schema": {"type": "string", "example": "jim@juice-sh.op"}}
            ],
        ),
        "/rest/user/reset-password": {
            "post": {
                "summary": "Сброс пароля",
                "security": [],
                "responses": _OK,
                # new != repeat -> 400, пароль не сбрасывается.
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "email": {"type": "string", "example": "probe@example.com"},
                                    "answer": {"type": "string", "example": "invalid-answer"},
                                    "new": {"type": "string", "example": "ProbeNew123!"},
                                    "repeat": {"type": "string", "example": "ProbeRepeat456!"},
                                },
                            }
                        }
                    }
                },
            }
        },
        "/rest/products/{id}/reviews": {
            "get": {
                "summary": "Отзывы о товаре",
                "security": [],
                "responses": _OK,
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}],
            },
            "put": {
                "summary": "Оставить отзыв о товаре",
                "security": _BEARER,
                "responses": _OK_AUTH,
                "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}],
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "message": {"type": "string", "example": "probe-review"},
                                    "author": {"type": "string", "example": "probe@example.com"},
                                },
                            }
                        }
                    }
                },
            },
        },
        "/rest/captcha": _get("CAPTCHA"),
        "/rest/image-captcha": _get("Image CAPTCHA"),
        "/rest/continue-code": _get("Continue code"),
        "/rest/country-mapping": _get("Country mapping"),
        "/rest/languages": _get("Языки"),
        "/rest/deluxe-membership": _get("Deluxe-членство", security=_BEARER),
        "/rest/wallet/balance": _get("Баланс кошелька", security=_BEARER),
        "/rest/memories": _get("Воспоминания", security=_BEARER),
        "/api/SecurityQuestions": _get("Секретные вопросы"),
        "/api/Recycles": _get("Recycles"),
        "/api/Recycles/{id}": _get(
            "Recycle по id",
            parameters=[{"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}],
        ),
        "/api/Quantitys": _get("Quantitys"),
        "/api/Deliverys": _get("Deliverys"),
        "/api/Cards": _get("Карты", security=_BEARER),
        "/api/Addresss": _get("Адреса", security=_BEARER),
        "/api/BasketItems": _get("Позиции корзины", security=_BEARER),
        "/api/Complaints": _get("Жалобы", security=_BEARER),
        "/redirect": _get(
            "Редирект",
            parameters=[
                {"name": "to", "in": "query", "required": False, "schema": {"type": "string", "example": "https://evil.example/"}}
            ],
        ),
    },
}

PROFILES = (
    {
        "name": "OWASP Juice Shop",
        "marker_path": "/",
        "marker": "<title>OWASP Juice Shop</title>",
        "spec": JUICE_SHOP_SPEC,
    },
)


async def detect_target_profile(client, target_url: str):
    """Распознаёт известную цель по маркеру; возвращает (имя, спека) или None."""
    for prof in PROFILES:
        try:
            r = await client.get(f"{target_url}{prof['marker_path']}")
        except httpx.HTTPError:
            continue
        if r.status_code == 200 and prof["marker"] in r.text:
            return prof["name"], prof["spec"]
    return None
