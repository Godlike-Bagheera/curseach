"""Профили известных целей: карта эндпоинтов для приложений без публичной OpenAPI-спеки.

Профиль — это только описание API (аналог импорта спеки/коллекции в ZAP/Postman).
Результатов проверок он не содержит: все находки добываются реальными запросами к цели.
Распознавание цели и применение профиля пишется в лог скана.
"""

import httpx

JUICE_SHOP_SPEC = {
    "openapi": "3.0.3",
    "info": {
        "title": "OWASP Juice Shop REST API (профиль цели)",
        "version": "17.0.0",
        "description": "Карта REST-эндпоинтов Juice Shop по server.ts проекта juice-shop/juice-shop.",
    },
    "servers": [{"url": "http://localhost:3000"}],
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}}},
    "paths": {
        "/rest/user/login": {
            "post": {
                "summary": "Логин",
                "security": [],
                "responses": {"200": {"description": "OK"}},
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
        "/rest/products/search": {
            "get": {
                "summary": "Поиск товаров",
                "security": [],
                "parameters": [
                    {"name": "q", "in": "query", "required": False, "schema": {"type": "string", "example": "apple"}}
                ],
                "responses": {"200": {"description": "OK"}},
            }
        },
        "/rest/track-order/{id}": {
            "get": {
                "summary": "Отслеживание заказа",
                "security": [],
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "string", "example": "1"}}
                ],
                "responses": {"200": {"description": "OK"}},
            }
        },
        "/rest/basket/{id}": {
            "get": {
                "summary": "Корзина",
                "security": [{"bearerAuth": []}],
                "parameters": [
                    {"name": "id", "in": "path", "required": True, "schema": {"type": "integer", "example": 1}}
                ],
                "responses": {
                    "200": {"description": "OK"},
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Forbidden"},
                },
            }
        },
        "/api/Users": {
            "get": {
                "summary": "Список пользователей",
                "security": [{"bearerAuth": []}],
                "responses": {
                    "200": {"description": "OK"},
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Forbidden"},
                },
            },
            "post": {
                "summary": "Регистрация",
                "security": [],
                "responses": {"200": {"description": "OK"}},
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
        "/rest/user/authentication-details": {
            "get": {
                "summary": "Учётные данные",
                "security": [{"bearerAuth": []}],
                "responses": {
                    "200": {"description": "OK"},
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Forbidden"},
                },
            }
        },
        "/rest/user/whoami": {
            "get": {
                "summary": "Текущий пользователь",
                "security": [{"bearerAuth": []}],
                "responses": {
                    "200": {"description": "OK"},
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Forbidden"},
                },
            }
        },
        "/rest/order-history": {
            "get": {
                "summary": "История заказов",
                "security": [{"bearerAuth": []}],
                "responses": {
                    "200": {"description": "OK"},
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Forbidden"},
                },
            }
        },
        "/rest/admin/application-configuration": {
            "get": {
                "summary": "Конфигурация (admin)",
                "security": [{"bearerAuth": []}],
                "responses": {
                    "200": {"description": "OK"},
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Forbidden"},
                },
            }
        },
        "/rest/admin/application-version": {
            "get": {"summary": "Версия", "security": [], "responses": {"200": {"description": "OK"}}}
        },
        "/api/Products": {"get": {"summary": "Товары", "security": [], "responses": {"200": {"description": "OK"}}}},
        "/api/Feedbacks": {
            "post": {
                "summary": "Отзыв",
                "security": [],
                "responses": {"200": {"description": "OK"}},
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
            }
        },
        "/rest/user/change-password": {
            "get": {
                "summary": "Смена пароля",
                "security": [{"bearerAuth": []}],
                "parameters": [
                    {"name": "old", "in": "query", "required": False, "schema": {"type": "string", "example": "test"}},
                    {"name": "new", "in": "query", "required": False, "schema": {"type": "string", "example": "test"}},
                    {
                        "name": "repeat",
                        "in": "query",
                        "required": False,
                        "schema": {"type": "string", "example": "test"},
                    },
                ],
                "responses": {
                    "200": {"description": "OK"},
                    "401": {"description": "Unauthorized"},
                    "403": {"description": "Forbidden"},
                },
            }
        },
        "/rest/captcha": {"get": {"summary": "CAPTCHA", "security": [], "responses": {"200": {"description": "OK"}}}},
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
