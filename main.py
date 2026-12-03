import os
import html
import pdfkit
import json
import time
import hmac
import hashlib
import base64

from datetime import date, datetime, timedelta
from typing import Literal
from fastapi.responses import Response

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError


# ==========================================
# CONFIGURAÇÕES
# ==========================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER", "eletroniza_app")
DB_PASSWORD = os.getenv("DB_PASSWORD", "Victor08")
DB_NAME = os.getenv("DB_NAME", "eletroniza")

if not DB_PASSWORD:
    raise RuntimeError("Configure DB_PASSWORD no arquivo .env")

DATABASE_URL = URL.create(
    drivername="mysql+pymysql",
    username=DB_USER,
    password=DB_PASSWORD,
    host=DB_HOST,
    port=DB_PORT,
    database=DB_NAME
)

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True
)

app = FastAPI(title="EletroNiza API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

password_hash = PasswordHash.recommended()

# ==========================================
# AUTENTICAÇÃO E TOKENS
# ==========================================

def gerar_token(usuario_id: int, tipo: str):
    payload = {
        "usuario_id": usuario_id,
        "tipo": tipo,
        "exp": int(time.time()) + 60 * 60 * 8
    }

    dados = json.dumps(payload, separators=(",", ":")).encode()
    dados_codificados = base64.urlsafe_b64encode(dados).decode().rstrip("=")

    assinatura = hmac.new(
        TOKEN_SECRET.encode(),
        dados_codificados.encode(),
        hashlib.sha256
    ).digest()

    assinatura_codificada = base64.urlsafe_b64encode(
        assinatura
    ).decode().rstrip("=")

    return f"{dados_codificados}.{assinatura_codificada}"


def validar_token(token: str):
    try:
        dados_codificados, assinatura_recebida = token.split(".")

        assinatura_esperada = hmac.new(
            TOKEN_SECRET.encode(),
            dados_codificados.encode(),
            hashlib.sha256
        ).digest()

        assinatura_esperada = base64.urlsafe_b64encode(
            assinatura_esperada
        ).decode().rstrip("=")

        if not hmac.compare_digest(
            assinatura_recebida,
            assinatura_esperada
        ):
            raise HTTPException(status_code=401, detail="Token inválido.")

        dados = base64.urlsafe_b64decode(
            dados_codificados + "=" * (-len(dados_codificados) % 4)
        )

        payload = json.loads(dados)

        if payload["exp"] < time.time():
            raise HTTPException(status_code=401, detail="Token expirado.")

        return payload

    except HTTPException:
        raise

    except Exception:
        raise HTTPException(status_code=401, detail="Token inválido.")

# ==========================================
# VERIFICAR USUÁRIO AUTENTICADO
# ==========================================

def obter_usuario_atual(authorization: str = Header(None)):
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail="Faça login para acessar esta função."
        )

    partes = authorization.split(" ")

    if len(partes) != 2 or partes[0].lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail="Formato de autenticação inválido."
        )

    payload = validar_token(partes[1])

    usuario_id = payload.get("usuario_id")

    if not usuario_id:
        raise HTTPException(
            status_code=401,
            detail="Token inválido."
        )

    try:
        with engine.connect() as conexao:
            usuario = conexao.execute(
                text("""
                    SELECT id, nome, email, login, tipo, status
                    FROM usuarios
                    WHERE id = :id
                    LIMIT 1
                """),
                {"id": usuario_id}
            ).mappings().first()

        if not usuario or usuario["status"] != "ativo":
            raise HTTPException(
                status_code=403,
                detail="Usuário inexistente ou bloqueado."
            )

        return dict(usuario)

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO VERIFICAR USUÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao verificar autenticação."
        )

# ==========================================
# CONTROLE DE PERMISSÕES POR PERFIL
# ==========================================

def exigir_perfil(*perfis_permitidos):
    def verificar(usuario: dict = Depends(obter_usuario_atual)):
        if usuario["tipo"] not in perfis_permitidos:
            raise HTTPException(
                status_code=403,
                detail="Você não tem permissão para realizar esta ação."
            )

        return usuario

    return verificar


# ==========================================
# CONFIGURAÇÃO DO PDFKIT
# ==========================================

CAMINHO_WKHTMLTOPDF = (
    r"C:\Program Files\wkhtmltopdf\bin\wkhtmltopdf.exe"
)

config_pdfkit = pdfkit.configuration(
    wkhtmltopdf=CAMINHO_WKHTMLTOPDF
)


# ==========================================
# MODELOS - USUÁRIOS
# ==========================================

class LoginRequest(BaseModel):
    usuario: str
    senha: str


class UsuarioCreate(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    email: str
    login: str
    senha: str = Field(min_length=1)
    tipo: Literal["administrador", "operador", "supervisor"]
    status: Literal["ativo", "bloqueado"] = "ativo"


class UsuarioEditar(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    email: str
    login: str
    tipo: Literal["administrador", "operador", "supervisor"]


# ==========================================
# MODELOS - ARMÁRIOS
# ==========================================

class ArmarioCreate(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    descricao: str | None = None
    localizacao: str | None = Field(default=None, max_length=150)
    capacidade: int = Field(ge=1)
    status: Literal["ativo", "inativo"] = "ativo"


class ArmarioEditar(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    descricao: str | None = None
    localizacao: str | None = Field(default=None, max_length=150)
    capacidade: int = Field(ge=1)
    status: Literal["ativo", "inativo"] = "ativo"


class ArmarioStatus(BaseModel):
    status: Literal["ativo", "inativo"]


# ==========================================
# MODELOS - FERRAMENTAS
# ==========================================

class FerramentaCreate(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    categoria: str = Field(min_length=1, max_length=80)
    descricao: str | None = None
    quantidade_total: int = Field(ge=0)
    armario_id: int | None = Field(default=None, ge=1)


class FerramentaEditar(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    categoria: str = Field(min_length=1, max_length=80)
    descricao: str | None = None
    quantidade_total: int = Field(ge=0)
    armario_id: int | None = Field(default=None, ge=1)


# ==========================================
# MODELOS - LOCAÇÕES
# ==========================================

class LocacaoCreate(BaseModel):
    usuario_id: int = Field(ge=1)
    ferramenta_id: int = Field(ge=1)
    quantidade: int = Field(ge=1)
    previsao_devolucao: date
    observacoes: str | None = None


# ==========================================
# INÍCIO E TESTE DO BANCO
# ==========================================

@app.get("/")
def inicio():
    return {
        "mensagem": "API EletroNiza funcionando!"
    }


@app.get("/teste-banco")
def teste_banco():
    try:
        with engine.connect() as conexao:
            conexao.execute(text("SELECT 1"))

        return {
            "status": "ok",
            "mensagem": "MySQL conectado com sucesso!"
        }

    except Exception as erro:
        print("ERRO NO BANCO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao conectar ao banco de dados."
        )


# ==========================================
# LOGIN
# ==========================================


def login(dados: LoginRequest):
    try:
        with engine.connect() as conexao:
            usuario = conexao.execute(
                text("""
                    SELECT id, nome, email, login, senha, tipo, status
                    FROM usuarios
                    WHERE login = :usuario OR email = :usuario
                    LIMIT 1
                """),
                {"usuario": dados.usuario}
                ).mappings().first()
            
        if not usuario:
            raise HTTPException(
                status_code=401,
                detail="Usuário ou senha incorretos."
            )

        if usuario["status"] != "ativo":
            raise HTTPException(
                status_code=403,
                detail="Este usuário está bloqueado."
            )

        if not password_hash.verify(dados.senha, usuario["senha"]):
            raise HTTPException(
                status_code=401,
                detail="Usuário ou senha incorretos."
            )

        token = gerar_token(usuario["id"], usuario["tipo"])
        print("TOKEN GERADO:", bool(token))
        print("TIPO DO TOKEN:", type(token))

        return {
            "mensagem": "Login realizado com sucesso!",
            "token": token,
            "usuario": {
                "id": usuario["id"],
                "nome": usuario["nome"],
                "email": usuario["email"],
                "login": usuario["login"],
                "tipo": usuario["tipo"],
                "status": usuario["status"]
            }
        }
        

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO NO LOGIN:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao realizar login."
        )


# ==========================================
# USUÁRIOS
# ==========================================

@app.post(
    "/usuarios",
    status_code=201,
    dependencies=[Depends(exigir_perfil("administrador"))]
)
def cadastrar_usuario(dados: UsuarioCreate):
    try:
        senha_criptografada = password_hash.hash(dados.senha)

        with engine.begin() as conexao:
            resultado = conexao.execute(
                text("""
                    INSERT INTO usuarios
                    (nome, email, login, senha, tipo, status)
                    VALUES
                    (:nome, :email, :login, :senha, :tipo, :status)
                """),
                {
                    "nome": dados.nome.strip(),
                    "email": dados.email.strip(),
                    "login": dados.login.strip(),
                    "senha": senha_criptografada,
                    "tipo": dados.tipo,
                    "status": dados.status
                }
            )

            novo_id = resultado.lastrowid

        return {
            "mensagem": "Usuário cadastrado com sucesso!",
            "id": novo_id
        }

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="E-mail ou login já cadastrado."
        )

    except Exception as erro:
        print("ERRO AO CADASTRAR USUÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao cadastrar usuário."
        )


@app.get(
    "/usuarios",
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def listar_usuarios():
    try:
        with engine.connect() as conexao:
            usuarios = conexao.execute(
                text("""
                    SELECT
                        id, nome, email, login,
                        tipo, status, data_cadastro
                    FROM usuarios
                    ORDER BY id DESC
                """)
            ).mappings().all()

        return [dict(usuario) for usuario in usuarios]

    except Exception as erro:
        print("ERRO AO LISTAR USUÁRIOS:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao listar usuários."
        )

@app.put(
    "/usuarios/{usuario_id}",
    dependencies=[Depends(exigir_perfil("administrador"))]
)
def editar_usuario(usuario_id: int, dados: UsuarioEditar):
    try:
        with engine.begin() as conexao:
            usuario = conexao.execute(
                text("""
                    SELECT id FROM usuarios WHERE id = :id
                """),
                {"id": usuario_id}
            ).first()

            if not usuario:
                raise HTTPException(
                    status_code=404,
                    detail="Usuário não encontrado."
                )

            conexao.execute(
                text("""
                    UPDATE usuarios
                    SET nome = :nome,
                        email = :email,
                        login = :login,
                        tipo = :tipo
                    WHERE id = :id
                """),
                {
                    "nome": dados.nome.strip(),
                    "email": dados.email.strip(),
                    "login": dados.login.strip(),
                    "tipo": dados.tipo,
                    "id": usuario_id
                }
            )

        return {
            "mensagem": "Usuário atualizado com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="E-mail ou login já utilizado por outro usuário."
        )

    except Exception as erro:
        print("ERRO AO EDITAR USUÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao editar usuário."
        )


@app.patch(
    "/usuarios/{usuario_id}/status",
    dependencies=[Depends(exigir_perfil("administrador"))]
)
def alterar_status_usuario(usuario_id: int):
    try:
        with engine.begin() as conexao:
            usuario = conexao.execute(
                text("""
                    SELECT status FROM usuarios WHERE id = :id
                """),
                {"id": usuario_id}
            ).mappings().first()

            if not usuario:
                raise HTTPException(
                    status_code=404,
                    detail="Usuário não encontrado."
                )

            novo_status = (
                "bloqueado"
                if usuario["status"] == "ativo"
                else "ativo"
            )

            conexao.execute(
                text("""
                    UPDATE usuarios
                    SET status = :status
                    WHERE id = :id
                """),
                {
                    "status": novo_status,
                    "id": usuario_id
                }
            )

        return {
            "mensagem": "Status atualizado com sucesso!",
            "status": novo_status
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO ALTERAR STATUS:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao alterar status."
        )


@app.delete(
    "/usuarios/{usuario_id}",
    dependencies=[Depends(exigir_perfil("administrador"))]
)
def excluir_usuario(usuario_id: int):
    try:
        with engine.begin() as conexao:
            resultado = conexao.execute(
                text("""
                    DELETE FROM usuarios WHERE id = :id
                """),
                {"id": usuario_id}
            )

            if resultado.rowcount == 0:
                raise HTTPException(
                    status_code=404,
                    detail="Usuário não encontrado."
                )

        return {
            "mensagem": "Usuário excluído com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não é possível excluir este usuário porque existem registros vinculados."
        )

    except Exception as erro:
        print("ERRO AO EXCLUIR USUÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao excluir usuário."
        )


# ==========================================
# ARMÁRIOS
# ==========================================

@app.post(
    "/armarios",
    status_code=201,
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def cadastrar_armario(dados: ArmarioCreate):
    nome = dados.nome.strip()

    if not nome:
        raise HTTPException(
            status_code=400,
            detail="O nome do armário é obrigatório."
        )

    try:
        with engine.begin() as conexao:
            existente = conexao.execute(
                text("""
                    SELECT id FROM armarios WHERE nome = :nome
                """),
                {"nome": nome}
            ).first()

            if existente:
                raise HTTPException(
                    status_code=409,
                    detail="Já existe um armário com esse nome."
                )

            resultado = conexao.execute(
                text("""
                    INSERT INTO armarios
                    (nome, descricao, localizacao, capacidade, status)
                    VALUES
                    (:nome, :descricao, :localizacao, :capacidade, :status)
                """),
                {
                    "nome": nome,
                    "descricao": dados.descricao,
                    "localizacao": dados.localizacao,
                    "capacidade": dados.capacidade,
                    "status": dados.status
                }
            )

            novo_id = resultado.lastrowid

        return {
            "mensagem": "Armário cadastrado com sucesso!",
            "id": novo_id
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO CADASTRAR ARMÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao cadastrar armário."
        )


@app.get("/armarios")
def listar_armarios(busca: str = ""):
    try:
        with engine.connect() as conexao:
            armarios = conexao.execute(
                text("""
                    SELECT
                        id, nome, descricao, localizacao,
                        capacidade, status, data_cadastro
                    FROM armarios
                    WHERE nome LIKE :busca
                       OR localizacao LIKE :busca
                    ORDER BY id DESC
                """),
                {"busca": f"%{busca.strip()}%"}
            ).mappings().all()

        return [dict(armario) for armario in armarios]

    except Exception as erro:
        print("ERRO AO LISTAR ARMÁRIOS:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao listar armários."
        )


@app.put(
    "/armarios/{armario_id}",
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def editar_armario(armario_id: int, dados: ArmarioEditar):
    nome = dados.nome.strip()

    if not nome:
        raise HTTPException(
            status_code=400,
            detail="O nome do armário é obrigatório."
        )

    try:
        with engine.begin() as conexao:
            armario = conexao.execute(
                text("""
                    SELECT id FROM armarios WHERE id = :id
                """),
                {"id": armario_id}
            ).first()

            if not armario:
                raise HTTPException(
                    status_code=404,
                    detail="Armário não encontrado."
                )

            duplicado = conexao.execute(
                text("""
                    SELECT id FROM armarios
                    WHERE nome = :nome AND id != :id
                """),
                {"nome": nome, "id": armario_id}
            ).first()

            if duplicado:
                raise HTTPException(
                    status_code=409,
                    detail="Já existe outro armário com esse nome."
                )

            conexao.execute(
                text("""
                    UPDATE armarios
                    SET nome = :nome,
                        descricao = :descricao,
                        localizacao = :localizacao,
                        capacidade = :capacidade,
                        status = :status
                    WHERE id = :id
                """),
                {
                    "nome": nome,
                    "descricao": dados.descricao,
                    "localizacao": dados.localizacao,
                    "capacidade": dados.capacidade,
                    "status": dados.status,
                    "id": armario_id
                }
            )

        return {
            "mensagem": "Armário atualizado com sucesso!"
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO EDITAR ARMÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao editar armário."
        )


@app.patch("/armarios/{armario_id}/status")
def alterar_status_armario(
    armario_id: int,
    dados: ArmarioStatus
):
    try:
        with engine.begin() as conexao:
            armario = conexao.execute(
                text("""
                    SELECT id FROM armarios WHERE id = :id
                """),
                {"id": armario_id}
            ).first()

            if not armario:
                raise HTTPException(
                    status_code=404,
                    detail="Armário não encontrado."
                )

            conexao.execute(
                text("""
                    UPDATE armarios
                    SET status = :status
                    WHERE id = :id
                """),
                {
                    "status": dados.status,
                    "id": armario_id
                }
            )

        return {
            "mensagem": "Status atualizado com sucesso!",
            "status": dados.status
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO ALTERAR STATUS DO ARMÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao alterar status do armário."
        )

@app.delete(
    "/armarios/{armario_id}",
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def excluir_armario(armario_id: int):
    try:
        with engine.begin() as conexao:
            armario = conexao.execute(
                text("""
                    SELECT id FROM armarios WHERE id = :id
                """),
                {"id": armario_id}
            ).first()

            if not armario:
                raise HTTPException(
                    status_code=404,
                    detail="Armário não encontrado."
                )

            conexao.execute(
                text("""
                    DELETE FROM armarios WHERE id = :id
                """),
                {"id": armario_id}
            )

        return {
            "mensagem": "Armário excluído com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não é possível excluir este armário porque existem ferramentas vinculadas."
        )

    except Exception as erro:
        print("ERRO AO EXCLUIR ARMÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao excluir armário."
        )


# ==========================================
# FERRAMENTAS
# ==========================================

@app.post(
    "/ferramentas",
    status_code=201,
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def cadastrar_ferramenta(dados: FerramentaCreate):
    nome = dados.nome.strip()
    categoria = dados.categoria.strip()

    if not nome or not categoria:
        raise HTTPException(
            status_code=400,
            detail="Nome e categoria são obrigatórios."
        )

    try:
        with engine.begin() as conexao:
            if dados.armario_id is not None:
                armario = conexao.execute(
                    text("""
                        SELECT id, status FROM armarios WHERE id = :id
                    """),
                    {"id": dados.armario_id}
                ).mappings().first()

                if not armario:
                    raise HTTPException(
                        status_code=404,
                        detail="Armário não encontrado."
                    )

                if armario["status"] != "ativo":
                    raise HTTPException(
                        status_code=400,
                        detail="Não é possível vincular a ferramenta a um armário inativo."
                    )

            quantidade = dados.quantidade_total
            status = "disponivel" if quantidade > 0 else "indisponivel"

            resultado = conexao.execute(
                text("""
                    INSERT INTO ferramentas (
                        nome, categoria, descricao,
                        quantidade_total, quantidade_disponivel,
                        armario_id, status
                    )
                    VALUES (
                        :nome, :categoria, :descricao,
                        :quantidade_total, :quantidade_disponivel,
                        :armario_id, :status
                    )
                """),
                {
                    "nome": nome,
                    "categoria": categoria,
                    "descricao": dados.descricao,
                    "quantidade_total": quantidade,
                    "quantidade_disponivel": quantidade,
                    "armario_id": dados.armario_id,
                    "status": status
                }
            )

            novo_id = resultado.lastrowid

        return {
            "mensagem": "Ferramenta cadastrada com sucesso!",
            "id": novo_id
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não foi possível vincular a ferramenta ao armário informado."
        )

    except Exception as erro:
        print("ERRO AO CADASTRAR FERRAMENTA:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao cadastrar ferramenta."
        )


@app.get("/ferramentas")
def listar_ferramentas(busca: str = ""):
    try:
        with engine.connect() as conexao:
            ferramentas = conexao.execute(
                text("""
                    SELECT
                        f.id,
                        f.nome,
                        f.categoria,
                        f.descricao,
                        f.quantidade_total,
                        f.quantidade_disponivel,
                        f.armario_id,
                        a.nome AS armario_nome,
                        f.status
                    FROM ferramentas f
                    LEFT JOIN armarios a ON f.armario_id = a.id
                    WHERE f.nome LIKE :busca
                       OR f.categoria LIKE :busca
                    ORDER BY f.id DESC
                """),
                {"busca": f"%{busca.strip()}%"}
            ).mappings().all()

        return [dict(ferramenta) for ferramenta in ferramentas]

    except Exception as erro:
        print("ERRO AO LISTAR FERRAMENTAS:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao listar ferramentas."
        )


@app.put("/ferramentas/{ferramenta_id}")
def editar_ferramenta(
    ferramenta_id: int,
    dados: FerramentaEditar
):
    nome = dados.nome.strip()
    categoria = dados.categoria.strip()

    if not nome or not categoria:
        raise HTTPException(
            status_code=400,
            detail="Nome e categoria são obrigatórios."
        )

    try:
        with engine.begin() as conexao:
            ferramenta = conexao.execute(
                text("""
                    SELECT quantidade_total, quantidade_disponivel
                    FROM ferramentas
                    WHERE id = :id
                """),
                {"id": ferramenta_id}
            ).mappings().first()

            if not ferramenta:
                raise HTTPException(
                    status_code=404,
                    detail="Ferramenta não encontrada."
                )

            emprestadas = (
                ferramenta["quantidade_total"]
                - ferramenta["quantidade_disponivel"]
            )

            if dados.quantidade_total < emprestadas:
                raise HTTPException(
                    status_code=400,
                    detail="A quantidade total não pode ser menor que a quantidade atualmente emprestada."
                )

            if dados.armario_id is not None:
                armario = conexao.execute(
                    text("""
                        SELECT id, status FROM armarios WHERE id = :id
                    """),
                    {"id": dados.armario_id}
                ).mappings().first()

                if not armario:
                    raise HTTPException(
                        status_code=404,
                        detail="Armário não encontrado."
                    )

                if armario["status"] != "ativo":
                    raise HTTPException(
                        status_code=400,
                        detail="Não é possível vincular a ferramenta a um armário inativo."
                    )

            nova_disponibilidade = dados.quantidade_total - emprestadas
            novo_status = (
                "disponivel"
                if nova_disponibilidade > 0
                else "indisponivel"
            )

            conexao.execute(
                text("""
                    UPDATE ferramentas
                    SET nome = :nome,
                        categoria = :categoria,
                        descricao = :descricao,
                        quantidade_total = :quantidade_total,
                        quantidade_disponivel = :quantidade_disponivel,
                        armario_id = :armario_id,
                        status = :status
                    WHERE id = :id
                """),
                {
                    "nome": nome,
                    "categoria": categoria,
                    "descricao": dados.descricao,
                    "quantidade_total": dados.quantidade_total,
                    "quantidade_disponivel": nova_disponibilidade,
                    "armario_id": dados.armario_id,
                    "status": novo_status,
                    "id": ferramenta_id
                }
            )

        return {
            "mensagem": "Ferramenta atualizada com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não foi possível vincular a ferramenta ao armário informado."
        )

    except Exception as erro:
        print("ERRO AO EDITAR FERRAMENTA:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao editar ferramenta."
        )


@app.delete(
    "/ferramentas/{ferramenta_id}",
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def excluir_ferramenta(ferramenta_id: int):
    try:
        with engine.begin() as conexao:
            resultado = conexao.execute(
                text("""
                    DELETE FROM ferramentas WHERE id = :id
                """),
                {"id": ferramenta_id}
            )

            if resultado.rowcount == 0:
                raise HTTPException(
                    status_code=404,
                    detail="Ferramenta não encontrada."
                )

        return {
            "mensagem": "Ferramenta excluída com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não é possível excluir esta ferramenta porque existem registros vinculados."
        )

    except Exception as erro:
        print("ERRO AO EXCLUIR FERRAMENTA:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao excluir ferramenta."
        )


# ==========================================
# LOCAÇÕES
# ==========================================

@app.post(
    "/locacoes",
    status_code=201,
    dependencies=[
        Depends(exigir_perfil(
            "administrador",
            "supervisor",
            "operador"
        ))
    ]
)
def cadastrar_locacao(dados: LocacaoCreate):

    if dados.previsao_devolucao < date.today():
        raise HTTPException(
            status_code=400,
            detail="A previsão de devolução não pode ser uma data passada."
        )

    try:
        with engine.begin() as conexao:

            usuario = conexao.execute(
                text("""
                    SELECT id, status
                    FROM usuarios
                    WHERE id = :id
                """),
                {"id": dados.usuario_id}
            ).mappings().first()

            if not usuario:
                raise HTTPException(
                    status_code=404,
                    detail="Usuário não encontrado."
                )

            if usuario["status"] != "ativo":
                raise HTTPException(
                    status_code=400,
                    detail="Não é possível realizar uma locação para um usuário bloqueado."
                )

            ferramenta = conexao.execute(
                text("""
                    SELECT id, quantidade_total, quantidade_disponivel
                    FROM ferramentas
                    WHERE id = :id
                    FOR UPDATE
                """),
                {"id": dados.ferramenta_id}
            ).mappings().first()

            if not ferramenta:
                raise HTTPException(
                    status_code=404,
                    detail="Ferramenta não encontrada."
                )

            if ferramenta["quantidade_disponivel"] < dados.quantidade:
                raise HTTPException(
                    status_code=400,
                    detail="Quantidade disponível insuficiente."
                )

            nova_quantidade = (
                ferramenta["quantidade_disponivel"] - dados.quantidade
            )

            novo_status = (
                "disponivel"
                if nova_quantidade > 0
                else "indisponivel"
            )

            resultado = conexao.execute(
                text("""
                    INSERT INTO locacoes (
                        usuario_id,
                        ferramenta_id,
                        quantidade,
                        previsao_devolucao,
                        observacoes,
                        status
                    )
                    VALUES (
                        :usuario_id,
                        :ferramenta_id,
                        :quantidade,
                        :previsao_devolucao,
                        :observacoes,
                        'ativa'
                    )
                """),
                {
                    "usuario_id": dados.usuario_id,
                    "ferramenta_id": dados.ferramenta_id,
                    "quantidade": dados.quantidade,
                    "previsao_devolucao": dados.previsao_devolucao,
                    "observacoes": dados.observacoes
                }
            )

            novo_id = resultado.lastrowid

            conexao.execute(
                text("""
                    UPDATE ferramentas
                    SET quantidade_disponivel = :quantidade,
                        status = :status
                    WHERE id = :id
                """),
                {
                    "quantidade": nova_quantidade,
                    "status": novo_status,
                    "id": dados.ferramenta_id
                }
            )

        return {
            "mensagem": "Locação cadastrada com sucesso!",
            "id": novo_id,
            "quantidade_disponivel": nova_quantidade
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não foi possível registrar a locação. Verifique o usuário e a ferramenta."
        )

    except Exception as erro:
        print("ERRO AO CADASTRAR LOCAÇÃO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao cadastrar locação."
        )


# ==========================================
# LISTAR E PESQUISAR LOCAÇÕES
# ==========================================

@app.get("/locacoes")
def listar_locacoes(busca: str = ""):

    try:
        with engine.begin() as conexao:

            conexao.execute(
                text("""
                    UPDATE locacoes
                    SET status = 'atrasada'
                    WHERE status = 'ativa'
                      AND previsao_devolucao < CURDATE()
                """)
            )

            locacoes = conexao.execute(
                text("""
                    SELECT
                        l.id,
                        l.usuario_id,
                        u.nome AS usuario_nome,
                        l.ferramenta_id,
                        f.nome AS ferramenta_nome,
                        l.quantidade,
                        l.data_locacao,
                        l.previsao_devolucao,
                        l.data_devolucao,
                        l.observacoes,
                        l.status
                    FROM locacoes l
                    INNER JOIN usuarios u
                        ON l.usuario_id = u.id
                    INNER JOIN ferramentas f
                        ON l.ferramenta_id = f.id
                    WHERE
                        u.nome LIKE :busca
                        OR f.nome LIKE :busca
                        OR CAST(l.id AS CHAR) LIKE :busca
                    ORDER BY l.id DESC
                """),
                {"busca": f"%{busca.strip()}%"}
            ).mappings().all()

        return [dict(locacao) for locacao in locacoes]

    except Exception as erro:
        print("ERRO AO LISTAR LOCAÇÕES:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao listar locações."
        )


# ==========================================
# DEVOLVER FERRAMENTA
# ==========================================

@app.post(
    "/locacoes/{locacao_id}/devolver",
    dependencies=[
        Depends(exigir_perfil(
            "administrador",
            "supervisor",
            "operador"
        ))
    ]
)
def devolver_locacao(locacao_id: int):

    try:
        with engine.begin() as conexao:

            locacao = conexao.execute(
                text("""
                    SELECT id, ferramenta_id, quantidade, status
                    FROM locacoes
                    WHERE id = :id
                    FOR UPDATE
                """),
                {"id": locacao_id}
            ).mappings().first()

            if not locacao:
                raise HTTPException(
                    status_code=404,
                    detail="Locação não encontrada."
                )

            if locacao["status"] == "concluida":
                raise HTTPException(
                    status_code=400,
                    detail="Esta locação já foi devolvida."
                )

            ferramenta = conexao.execute(
                text("""
                    SELECT id, quantidade_total, quantidade_disponivel
                    FROM ferramentas
                    WHERE id = :id
                    FOR UPDATE
                """),
                {"id": locacao["ferramenta_id"]}
            ).mappings().first()

            if not ferramenta:
                raise HTTPException(
                    status_code=404,
                    detail="Ferramenta vinculada à locação não encontrada."
                )

            nova_quantidade = (
                ferramenta["quantidade_disponivel"] + locacao["quantidade"]
            )

            if nova_quantidade > ferramenta["quantidade_total"]:
                raise HTTPException(
                    status_code=400,
                    detail="A devolução ultrapassaria a quantidade total cadastrada."
                )

            novo_status = (
                "disponivel"
                if nova_quantidade > 0
                else "indisponivel"
            )

            conexao.execute(
                text("""
                    UPDATE ferramentas
                    SET quantidade_disponivel = :quantidade,
                        status = :status
                    WHERE id = :id
                """),
                {
                    "quantidade": nova_quantidade,
                    "status": novo_status,
                    "id": locacao["ferramenta_id"]
                }
            )

            conexao.execute(
                text("""
                    UPDATE locacoes
                    SET data_devolucao = NOW(),
                        status = 'concluida'
                    WHERE id = :id
                """),
                {"id": locacao_id}
            )

        return {
            "mensagem": "Devolução realizada com sucesso!",
            "quantidade_disponivel": nova_quantidade
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO DEVOLVER FERRAMENTA:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao registrar devolução."
        )

    
# ==========================================
# RENOVAR LOCAÇÃO
# ==========================================

class LocacaoRenovar(BaseModel):
    previsao_devolucao: date


@app.patch(
    "/locacoes/{locacao_id}/renovar",
    dependencies=[
        Depends(exigir_perfil(
            "administrador",
            "supervisor",
            "operador"
        ))
    ]
)
def renovar_locacao(
    locacao_id: int,
    dados: LocacaoRenovar
):
    try:
        with engine.begin() as conexao:

            locacao = conexao.execute(
                text("""
                    SELECT id, status
                    FROM locacoes
                    WHERE id = :id
                    FOR UPDATE
                """),
                {"id": locacao_id}
            ).mappings().first()

            if not locacao:
                raise HTTPException(
                    status_code=404,
                    detail="Locação não encontrada."
                )

            if locacao["status"] not in ("ativa", "atrasada"):
                raise HTTPException(
                    status_code=400,
                    detail="Somente locações não devolvidas podem ser renovadas."
                )

            hoje = date.today()

            if dados.previsao_devolucao <= hoje:
                raise HTTPException(
                    status_code=400,
                    detail="A nova previsão deve ser uma data futura."
                )

            conexao.execute(
                text("""
                    UPDATE locacoes
                    SET previsao_devolucao = :previsao,
                        status = 'ativa'
                    WHERE id = :id
                """),
                {
                    "previsao": dados.previsao_devolucao,
                    "id": locacao_id
                }
            )

        return {
            "mensagem": "Locação renovada com sucesso!",
            "nova_previsao": dados.previsao_devolucao
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO RENOVAR LOCAÇÃO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao renovar locação."
        )



# ==========================================
# RELATÓRIOS EM JSON
# ==========================================

@app.get(
    "/relatorios",
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def obter_relatorios():
    try:
        with engine.begin() as conexao:

            conexao.execute(text("""
                UPDATE locacoes
                SET status = 'atrasada'
                WHERE status = 'ativa'
                  AND previsao_devolucao < CURDATE()
            """))

            resumo = conexao.execute(text("""
                SELECT
                    (SELECT COUNT(*) FROM ferramentas) AS total_ferramentas,
                    (SELECT COALESCE(SUM(quantidade_total), 0)
                     FROM ferramentas) AS quantidade_total_ferramentas,
                    (SELECT COALESCE(SUM(quantidade_disponivel), 0)
                     FROM ferramentas) AS quantidade_disponivel,
                    (SELECT COUNT(*) FROM usuarios) AS total_usuarios,
                    (SELECT COUNT(*) FROM armarios) AS total_armarios,
                    (SELECT COUNT(*) FROM locacoes) AS total_locacoes,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'ativa') AS locacoes_ativas,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'atrasada') AS locacoes_atrasadas,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'concluida') AS locacoes_concluidas
            """)).mappings().one()

            ferramentas = conexao.execute(text("""
                SELECT
                    f.id,
                    f.nome,
                    SUM(l.quantidade) AS quantidade_emprestada,
                    COUNT(l.id) AS total_locacoes
                FROM locacoes l
                INNER JOIN ferramentas f
                    ON f.id = l.ferramenta_id
                GROUP BY f.id, f.nome
                ORDER BY quantidade_emprestada DESC
                LIMIT 5
            """)).mappings().all()

            historico = conexao.execute(text("""
                SELECT
                    l.id,
                    u.nome AS usuario_nome,
                    f.nome AS ferramenta_nome,
                    l.quantidade,
                    l.data_locacao,
                    l.previsao_devolucao,
                    l.data_devolucao,
                    l.status
                FROM locacoes l
                INNER JOIN usuarios u
                    ON u.id = l.usuario_id
                INNER JOIN ferramentas f
                    ON f.id = l.ferramenta_id
                ORDER BY l.id DESC
                LIMIT 20
            """)).mappings().all()

        return {
            "resumo": dict(resumo),
            "ferramentas_mais_locadas": [
                dict(item) for item in ferramentas
            ],
            "historico": [
                dict(item) for item in historico
            ]
        }

    except Exception as erro:
        print(f"Erro ao gerar relatórios: {erro}")
        raise HTTPException(
            status_code=500,
            detail="Erro ao gerar relatórios."
        )


# ==========================================
# GERAR RELATÓRIO EM PDF
# ==========================================

@app.get(
    "/relatorios/pdf",
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def gerar_relatorio_pdf():
    try:
        with engine.begin() as conexao:

            # Atualizar locações atrasadas
            conexao.execute(text("""
                UPDATE locacoes
                SET status = 'atrasada'
                WHERE status = 'ativa'
                  AND previsao_devolucao < CURDATE()
            """))

            # Buscar indicadores
            resumo = conexao.execute(text("""
                SELECT
                    (SELECT COUNT(*) FROM ferramentas) AS total_ferramentas,
                    (SELECT COALESCE(SUM(quantidade_total), 0)
                     FROM ferramentas) AS quantidade_total_ferramentas,
                    (SELECT COALESCE(SUM(quantidade_disponivel), 0)
                     FROM ferramentas) AS quantidade_disponivel,
                    (SELECT COUNT(*) FROM usuarios) AS total_usuarios,
                    (SELECT COUNT(*) FROM armarios) AS total_armarios,
                    (SELECT COUNT(*) FROM locacoes) AS total_locacoes,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'ativa') AS locacoes_ativas,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'atrasada') AS locacoes_atrasadas,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'concluida') AS locacoes_concluidas
            """)).mappings().one()

            # Buscar ferramentas mais locadas
            ferramentas = conexao.execute(text("""
                SELECT
                    f.nome,
                    SUM(l.quantidade) AS quantidade_emprestada,
                    COUNT(l.id) AS total_locacoes
                FROM locacoes l
                INNER JOIN ferramentas f
                    ON f.id = l.ferramenta_id
                GROUP BY f.id, f.nome
                ORDER BY quantidade_emprestada DESC
                LIMIT 5
            """)).mappings().all()

            # Buscar histórico das locações
            historico = conexao.execute(text("""
                SELECT
                    l.id,
                    u.nome AS usuario_nome,
                    f.nome AS ferramenta_nome,
                    l.quantidade,
                    l.data_locacao,
                    l.previsao_devolucao,
                    l.data_devolucao,
                    l.status
                FROM locacoes l
                INNER JOIN usuarios u
                    ON u.id = l.usuario_id
                INNER JOIN ferramentas f
                    ON f.id = l.ferramenta_id
                ORDER BY l.id DESC
                LIMIT 20
            """)).mappings().all()

        # ==========================================
        # FUNÇÕES AUXILIARES
        # ==========================================

        def seguro(valor):
            if valor is None:
                return "-"
            return html.escape(str(valor))

        def formatar_data(valor):
            if valor is None:
                return "-"

            if hasattr(valor, "strftime"):
                if hasattr(valor, "hour"):
                    return valor.strftime("%d/%m/%Y %H:%M")
                return valor.strftime("%d/%m/%Y")

            return seguro(valor)

        # ==========================================
        # FERRAMENTAS MAIS LOCADAS
        # ==========================================

        linhas_ferramentas = ""

        if ferramentas:
            for ferramenta in ferramentas:
                linhas_ferramentas += f"""
                    <tr>
                        <td>{seguro(ferramenta["nome"])}</td>
                        <td>{seguro(ferramenta["quantidade_emprestada"])}</td>
                        <td>{seguro(ferramenta["total_locacoes"])}</td>
                    </tr>
                """
        else:
            linhas_ferramentas = """
                <tr>
                    <td colspan="3">Nenhuma locação registrada.</td>
                </tr>
            """

        # ==========================================
        # HISTÓRICO DE LOCAÇÕES
        # ==========================================

        linhas_historico = ""

        if historico:
            for item in historico:
                status = {
                    "ativa": "Ativa",
                    "atrasada": "Atrasada",
                    "concluida": "Concluída"
                }.get(item["status"], item["status"])

                linhas_historico += f"""
                    <tr>
                        <td>{seguro(item["id"])}</td>
                        <td>{seguro(item["usuario_nome"])}</td>
                        <td>{seguro(item["ferramenta_nome"])}</td>
                        <td>{seguro(item["quantidade"])}</td>
                        <td>{formatar_data(item["data_locacao"])}</td>
                        <td>{formatar_data(item["previsao_devolucao"])}</td>
                        <td>{formatar_data(item["data_devolucao"])}</td>
                        <td>{seguro(status)}</td>
                    </tr>
                """
        else:
            linhas_historico = """
                <tr>
                    <td colspan="8">Nenhuma locação registrada.</td>
                </tr>
            """

        # ==========================================
        # TERMOS DE RESPONSABILIDADE
        # ==========================================

        termos_responsabilidade = ""

        if historico:
            for item in historico:
                nome_responsavel = seguro(item["usuario_nome"])
                nome_ferramenta = seguro(item["ferramenta_nome"])
                quantidade = seguro(item["quantidade"])
                id_locacao = seguro(item["id"])

                data_locacao = formatar_data(item["data_locacao"])
                data_prevista = formatar_data(
                    item["previsao_devolucao"]
                )

                termos_responsabilidade += f"""
                    <section class="termo">

                        <div class="termo-cabecalho">
                            <h1>EletroNiza</h1>
                            <p>Termo de Responsabilidade de Ferramentas</p>
                        </div>

                        <div class="numero-termo">
                            Termo referente à locação nº {id_locacao}
                        </div>

                        <h2>Identificação do responsável</h2>

                        <div class="dados-termo">
                            <p>
                                <strong>Nome do responsável:</strong>
                                {nome_responsavel}
                            </p>

                            <p>
                                <strong>Ferramenta:</strong>
                                {nome_ferramenta}
                            </p>

                            <p>
                                <strong>Quantidade retirada:</strong>
                                {quantidade}
                            </p>

                            <p>
                                <strong>Data da locação:</strong>
                                {data_locacao}
                            </p>

                            <p>
                                <strong>Previsão de devolução:</strong>
                                {data_prevista}
                            </p>
                        </div>

                        <h2>Termo de compromisso</h2>

                        <p class="texto-termo">
                            Eu, <strong>{nome_responsavel}</strong>,
                            identificado(a) como responsável pela locação
                            registrada no sistema EletroNiza, declaro que
                            recebi a ferramenta informada acima e assumo
                            a responsabilidade por sua guarda e conservação.
                        </p>

                        <p class="texto-termo">
                            Comprometo-me a devolver a ferramenta e a
                            quantidade indicada até a data prevista,
                            mantendo-a em boas condições de uso.
                        </p>

                        <p class="texto-termo">
                            Também me comprometo a comunicar imediatamente
                            ao responsável pelo setor qualquer dano,
                            problema ou ocorrência envolvendo a ferramenta
                            durante o período da locação.
                        </p>

                        <p class="texto-termo">
                            Declaro estar ciente de que a ferramenta
                            permanece sob minha responsabilidade até que
                            sua devolução seja registrada pelo sistema.
                        </p>

                        <div class="declaracao">
                            Declaro que li e estou de acordo com as
                            condições descritas neste termo.
                        </div>

                        <div class="assinatura">
                            <div class="linha-assinatura"></div>
                            <strong>{nome_responsavel}</strong>
                            <span>Assinatura do responsável</span>
                        </div>

                        <div class="data-assinatura">
                            Data da assinatura: ____/____/________
                        </div>

                        <div class="rodape-termo">
                            EletroNiza - Sistema de gerenciamento de ferramentas
                        </div>

                    </section>
                """
        else:
            termos_responsabilidade = """
                <section class="termo">
                    <h2>Termos de responsabilidade</h2>
                    <p>Não existem locações registradas para gerar termos.</p>
                </section>
            """

        # ==========================================
        # DATA DE GERAÇÃO
        # ==========================================

        data_geracao = date.today().strftime("%d/%m/%Y")

        # ==========================================
        # HTML DO PDF
        # ==========================================

        documento_html = f"""
        <!DOCTYPE html>
        <html lang="pt-br">

        <head>
            <meta charset="UTF-8">

            <style>

                body {{
                    font-family: Arial, sans-serif;
                    color: #32104f;
                    font-size: 12px;
                    margin: 0;
                }}

                .cabecalho {{
                    background-color: #32104f;
                    color: white;
                    padding: 22px;
                    text-align: center;
                    border-radius: 8px;
                }}

                .cabecalho h1 {{
                    margin: 0;
                    font-size: 25px;
                }}

                .cabecalho p {{
                    margin: 7px 0 0;
                    color: #eadbfa;
                }}

                .data {{
                    text-align: right;
                    color: #666;
                    margin: 15px 0;
                }}

                h2 {{
                    color: #49166b;
                    font-size: 17px;
                    margin-top: 25px;
                    border-bottom: 2px solid #eadbfa;
                    padding-bottom: 7px;
                }}

                .indicadores {{
                    width: 100%;
                    border-collapse: separate;
                    border-spacing: 7px;
                }}

                .indicadores td {{
                    background-color: #f5effb;
                    border: 1px solid #eadbfa;
                    padding: 13px 8px;
                    text-align: center;
                    width: 25%;
                }}

                .indicadores strong {{
                    display: block;
                    font-size: 21px;
                    color: #68219b;
                    margin-bottom: 5px;
                }}

                .indicadores span {{
                    color: #555;
                    font-size: 10px;
                }}

                table.dados {{
                    width: 100%;
                    border-collapse: collapse;
                    margin-top: 10px;
                }}

                table.dados th {{
                    background-color: #49166b;
                    color: white;
                    padding: 9px 7px;
                    text-align: left;
                }}

                table.dados td {{
                    border: 1px solid #ddd;
                    padding: 8px 7px;
                    color: #333;
                }}

                table.dados tr:nth-child(even) {{
                    background-color: #f5effb;
                }}

                .rodape {{
                    margin-top: 25px;
                    padding-top: 10px;
                    border-top: 1px solid #ddd;
                    text-align: center;
                    color: #777;
                    font-size: 10px;
                }}

                /* TERMO DE RESPONSABILIDADE */

                .termo {{
                    page-break-before: always;
                    page-break-inside: avoid;
                    color: #333;
                    padding: 10px 15px;
                    font-size: 13px;
                }}

                .termo-cabecalho {{
                    background-color: #32104f;
                    color: white;
                    text-align: center;
                    padding: 20px;
                    border-radius: 8px;
                }}

                .termo-cabecalho h1 {{
                    margin: 0;
                    font-size: 25px;
                }}

                .termo-cabecalho p {{
                    color: #eadbfa;
                    margin: 7px 0 0;
                    font-size: 13px;
                }}

                .numero-termo {{
                    text-align: right;
                    margin-top: 20px;
                    color: #666;
                    font-size: 11px;
                }}

                .termo h2 {{
                    color: #49166b;
                    font-size: 16px;
                    margin-top: 25px;
                    border-bottom: 2px solid #eadbfa;
                    padding-bottom: 7px;
                }}

                .dados-termo {{
                    background-color: #f5effb;
                    border: 1px solid #eadbfa;
                    padding: 12px 18px;
                    border-radius: 6px;
                    margin-top: 12px;
                }}

                .dados-termo p {{
                    margin: 8px 0;
                }}

                .texto-termo {{
                    text-align: justify;
                    line-height: 1.8;
                    margin: 15px 0;
                }}

                .declaracao {{
                    background-color: #f5effb;
                    border-left: 4px solid #68219b;
                    padding: 13px;
                    margin-top: 25px;
                    line-height: 1.6;
                }}

                .assinatura {{
                    width: 55%;
                    margin: 65px auto 0;
                    text-align: center;
                }}

                .linha-assinatura {{
                    border-top: 1px solid #333;
                    margin-bottom: 8px;
                }}

                .assinatura strong {{
                    display: block;
                    color: #32104f;
                    margin-bottom: 4px;
                }}

                .assinatura span {{
                    color: #666;
                    font-size: 11px;
                }}

                .data-assinatura {{
                    text-align: right;
                    margin-top: 35px;
                    color: #444;
                }}

                .rodape-termo {{
                    border-top: 1px solid #ddd;
                    margin-top: 35px;
                    padding-top: 10px;
                    text-align: center;
                    color: #777;
                    font-size: 10px;
                }}

            </style>
        </head>

        <body>

            <div class="cabecalho">
                <h1>EletroNiza</h1>
                <p>Relatório geral de gerenciamento</p>
            </div>

            <p class="data">
                Relatório gerado em: {data_geracao}
            </p>

            <h2>Resumo geral</h2>

            <table class="indicadores">
                <tr>
                    <td>
                        <strong>{resumo["total_ferramentas"]}</strong>
                        <span>Tipos de ferramentas</span>
                    </td>

                    <td>
                        <strong>{resumo["quantidade_total_ferramentas"]}</strong>
                        <span>Unidades cadastradas</span>
                    </td>

                    <td>
                        <strong>{resumo["quantidade_disponivel"]}</strong>
                        <span>Unidades disponíveis</span>
                    </td>

                    <td>
                        <strong>{resumo["total_usuarios"]}</strong>
                        <span>Usuários cadastrados</span>
                    </td>
                </tr>

                <tr>
                    <td>
                        <strong>{resumo["total_armarios"]}</strong>
                        <span>Armários cadastrados</span>
                    </td>

                    <td>
                        <strong>{resumo["total_locacoes"]}</strong>
                        <span>Total de locações</span>
                    </td>

                    <td>
                        <strong>{resumo["locacoes_ativas"]}</strong>
                        <span>Locações ativas</span>
                    </td>

                    <td>
                        <strong>{resumo["locacoes_atrasadas"]}</strong>
                        <span>Locações atrasadas</span>
                    </td>
                </tr>
            </table>

            <h2>Situação das locações</h2>

            <table class="dados">
                <thead>
                    <tr>
                        <th>Locações ativas</th>
                        <th>Locações atrasadas</th>
                        <th>Locações concluídas</th>
                    </tr>
                </thead>

                <tbody>
                    <tr>
                        <td>{resumo["locacoes_ativas"]}</td>
                        <td>{resumo["locacoes_atrasadas"]}</td>
                        <td>{resumo["locacoes_concluidas"]}</td>
                    </tr>
                </tbody>
            </table>

            <h2>Ferramentas mais locadas</h2>

            <table class="dados">
                <thead>
                    <tr>
                        <th>Ferramenta</th>
                        <th>Quantidade emprestada</th>
                        <th>Total de locações</th>
                    </tr>
                </thead>

                <tbody>
                    {linhas_ferramentas}
                </tbody>
            </table>

            <h2>Histórico de locações</h2>

            <table class="dados">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Usuário</th>
                        <th>Ferramenta</th>
                        <th>Quantidade</th>
                        <th>Data da locação</th>
                        <th>Previsão de devolução</th>
                        <th>Data da devolução</th>
                        <th>Status</th>
                    </tr>
                </thead>

                <tbody>
                    {linhas_historico}
                </tbody>
            </table>

            <div class="rodape">
                EletroNiza - Sistema de gerenciamento de ferramentas
            </div>

            <!-- TERMOS DE RESPONSABILIDADE -->

            {termos_responsabilidade}

        </body>
        </html>
        """

        # ==========================================
        # CONVERTER HTML PARA PDF
        # ==========================================

        arquivo_pdf = pdfkit.from_string(
            documento_html,
            False,
            configuration=config_pdfkit,
            options={
                "encoding": "UTF-8",
                "page-size": "A4",
                "orientation": "Landscape",
                "margin-top": "12mm",
                "margin-right": "10mm",
                "margin-bottom": "15mm",
                "margin-left": "10mm",
                "footer-center": "Página [page] de [toPage]",
                "footer-font-size": "8"
            }
        )

        # ==========================================
        # ENTREGAR PDF PARA DOWNLOAD
        # ==========================================

        return Response(
            content=arquivo_pdf,
            media_type="application/pdf",
            headers={
                "Content-Disposition": (
                    'attachment; filename="relatorio_eletroniza.pdf"'
                )
            }
        )

    except Exception as erro:
        print("ERRO AO GERAR PDF:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao gerar o relatório em PDF."
        )

import os
import html
import pdfkit

from datetime import date
from typing import Literal
from fastapi.responses import Response
 
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError
from dotenv import load_dotenv
from pathlib import Path

# ==========================================
# CONFIGURAÇÕES
# ==========================================

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")
print("ARQUIVO ENV:", BASE_DIR / ".env")
print("ARQUIVO EXISTE:", (BASE_DIR / ".env").exists())
print("TOKEN CARREGADO:", bool(os.getenv("TOKEN_SECRET")))

DB_HOST = os.getenv("DB_HOST", "127.0.0.1")
DB_PORT = int(os.getenv("DB_PORT", "3306"))
DB_USER = os.getenv("DB_USER", "eletroniza_app")
DB_PASSWORD = os.getenv("DB_PASSWORD", "Victor08")
DB_NAME = os.getenv("DB_NAME", "eletroniza")
TOKEN_SECRET = os.getenv("TOKEN_SECRET")

if not TOKEN_SECRET:
    raise RuntimeError("Configure TOKEN_SECRET no arquivo .env")

if not DB_PASSWORD:
    raise RuntimeError("Configure DB_PASSWORD no arquivo .env")

DATABASE_URL = URL.create(
    drivername="mysql+pymysql",
    username=DB_USER,
    password=DB_PASSWORD,
    host=DB_HOST,
    port=DB_PORT,
    database=DB_NAME
)

engine = create_engine(
    DATABASE_URL,
    pool_pre_ping=True
)

app = FastAPI(title="EletroNiza API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)

password_hash = PasswordHash.recommended()


# ==========================================
# REGISTRAR ATIVIDADES DO SISTEMA
# ==========================================

def registrar_atividade(conexao, descricao, tipo):
    conexao.execute(
        text("""
            INSERT INTO atividades (descricao, tipo)
            VALUES (:descricao, :tipo)
        """),
        {
            "descricao": descricao,
            "tipo": tipo
        }
    )



# ==========================================
# CONFIGURAÇÃO DO PDFKIT
# ==========================================

CAMINHO_WKHTMLTOPDF = (
    r"C:\Program Files\wkhtmltopdf\bin\wkhtmltopdf.exe"
)

config_pdfkit = pdfkit.configuration(
    wkhtmltopdf=CAMINHO_WKHTMLTOPDF
)


# ==========================================
# MODELOS - USUÁRIOS
# ==========================================

class LoginRequest(BaseModel):
    usuario: str
    senha: str


class UsuarioCreate(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    email: str
    login: str
    senha: str = Field(min_length=1)
    tipo: Literal["administrador", "operador", "supervisor"]
    status: Literal["ativo", "bloqueado"] = "ativo"


class UsuarioEditar(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    email: str
    login: str
    tipo: Literal["administrador", "operador", "supervisor"]


# ==========================================
# MODELOS - ARMÁRIOS
# ==========================================

class ArmarioCreate(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    descricao: str | None = None
    localizacao: str | None = Field(default=None, max_length=150)
    capacidade: int = Field(ge=1)
    status: Literal["ativo", "inativo"] = "ativo"


class ArmarioEditar(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    descricao: str | None = None
    localizacao: str | None = Field(default=None, max_length=150)
    capacidade: int = Field(ge=1)
    status: Literal["ativo", "inativo"] = "ativo"


class ArmarioStatus(BaseModel):
    status: Literal["ativo", "inativo"]


# ==========================================
# MODELOS - FERRAMENTAS
# ==========================================

class FerramentaCreate(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    categoria: str = Field(min_length=1, max_length=80)
    descricao: str | None = None
    quantidade_total: int = Field(ge=0)
    armario_id: int | None = Field(default=None, ge=1)


class FerramentaEditar(BaseModel):
    nome: str = Field(min_length=1, max_length=100)
    categoria: str = Field(min_length=1, max_length=80)
    descricao: str | None = None
    quantidade_total: int = Field(ge=0)
    armario_id: int | None = Field(default=None, ge=1)


# ==========================================
# MODELOS - LOCAÇÕES
# ==========================================

class LocacaoCreate(BaseModel):
    usuario_id: int = Field(ge=1)
    ferramenta_id: int = Field(ge=1)
    quantidade: int = Field(ge=1)
    previsao_devolucao: date
    observacoes: str | None = None


# ==========================================
# INÍCIO E TESTE DO BANCO
# ==========================================

@app.get("/")
def inicio():
    return {
        "mensagem": "API EletroNiza funcionando!"
    }


@app.get("/teste-banco")
def teste_banco():
    try:
        with engine.connect() as conexao:
            conexao.execute(text("SELECT 1"))

        return {
            "status": "ok",
            "mensagem": "MySQL conectado com sucesso!"
        }

    except Exception as erro:
        print("ERRO NO BANCO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao conectar ao banco de dados."
        )


# ==========================================
# LOGIN
# ==========================================


@app.post("/login")
def login(dados: LoginRequest):
    print("LOGIN NOVO EXECUTADO")

    try:
        with engine.connect() as conexao:
            usuario = conexao.execute(
                text("""
                    SELECT id, nome, email, login, senha, tipo, status
                    FROM usuarios
                    WHERE login = :usuario OR email = :usuario
                    LIMIT 1
                """),
                {"usuario": dados.usuario}
            ).mappings().first()

        if not usuario:
            raise HTTPException(
                status_code=401,
                detail="Usuário ou senha incorretos."
            )

        if usuario["status"] != "ativo":
            raise HTTPException(
                status_code=403,
                detail="Este usuário está bloqueado."
            )

        if not password_hash.verify(dados.senha, usuario["senha"]):
            raise HTTPException(
                status_code=401,
                detail="Usuário ou senha incorretos."
            )

        token = gerar_token(usuario["id"], usuario["tipo"])

        return {
            "mensagem": "Login realizado com sucesso!",
            "token": token,
            "usuario": {
                "id": usuario["id"],
                "nome": usuario["nome"],
                "email": usuario["email"],
                "login": usuario["login"],
                "tipo": usuario["tipo"],
                "status": usuario["status"]
            }
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO NO LOGIN:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao realizar login."
        )

# ==========================================
# USUÁRIOS
# ==========================================

@app.post("/usuarios", status_code=201)
def cadastrar_usuario(dados: UsuarioCreate):
    try:
        senha_criptografada = password_hash.hash(dados.senha)

        with engine.begin() as conexao:
            resultado = conexao.execute(
                text("""
                    INSERT INTO usuarios
                    (nome, email, login, senha, tipo, status)
                    VALUES
                    (:nome, :email, :login, :senha, :tipo, :status)
                """),
                {
                    "nome": dados.nome.strip(),
                    "email": dados.email.strip(),
                    "login": dados.login.strip(),
                    "senha": senha_criptografada,
                    "tipo": dados.tipo,
                    "status": dados.status
                }
            )

            novo_id = resultado.lastrowid

        return {
            "mensagem": "Usuário cadastrado com sucesso!",
            "id": novo_id
        }

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="E-mail ou login já cadastrado."
        )

    except Exception as erro:
        print("ERRO AO CADASTRAR USUÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao cadastrar usuário."
        )


@app.get("/usuarios")
def listar_usuarios():
    try:
        with engine.connect() as conexao:
            usuarios = conexao.execute(
                text("""
                    SELECT
                        id, nome, email, login,
                        tipo, status, data_cadastro
                    FROM usuarios
                    ORDER BY id DESC
                """)
            ).mappings().all()

        return [dict(usuario) for usuario in usuarios]

    except Exception as erro:
        print("ERRO AO LISTAR USUÁRIOS:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao listar usuários."
        )


@app.put("/usuarios/{usuario_id}")
def editar_usuario(usuario_id: int, dados: UsuarioEditar):
    try:
        with engine.begin() as conexao:
            usuario = conexao.execute(
                text("""
                    SELECT id FROM usuarios WHERE id = :id
                """),
                {"id": usuario_id}
            ).first()

            if not usuario:
                raise HTTPException(
                    status_code=404,
                    detail="Usuário não encontrado."
                )

            conexao.execute(
                text("""
                    UPDATE usuarios
                    SET nome = :nome,
                        email = :email,
                        login = :login,
                        tipo = :tipo
                    WHERE id = :id
                """),
                {
                    "nome": dados.nome.strip(),
                    "email": dados.email.strip(),
                    "login": dados.login.strip(),
                    "tipo": dados.tipo,
                    "id": usuario_id
                }
            )

        return {
            "mensagem": "Usuário atualizado com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="E-mail ou login já utilizado por outro usuário."
        )

    except Exception as erro:
        print("ERRO AO EDITAR USUÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao editar usuário."
        )


@app.patch("/usuarios/{usuario_id}/status")
def alterar_status_usuario(usuario_id: int):
    try:
        with engine.begin() as conexao:
            usuario = conexao.execute(
                text("""
                    SELECT status FROM usuarios WHERE id = :id
                """),
                {"id": usuario_id}
            ).mappings().first()

            if not usuario:
                raise HTTPException(
                    status_code=404,
                    detail="Usuário não encontrado."
                )

            novo_status = (
                "bloqueado"
                if usuario["status"] == "ativo"
                else "ativo"
            )

            conexao.execute(
                text("""
                    UPDATE usuarios
                    SET status = :status
                    WHERE id = :id
                """),
                {
                    "status": novo_status,
                    "id": usuario_id
                }
            )

        return {
            "mensagem": "Status atualizado com sucesso!",
            "status": novo_status
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO ALTERAR STATUS:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao alterar status."
        )


@app.delete("/usuarios/{usuario_id}")
def excluir_usuario(usuario_id: int):
    try:
        with engine.begin() as conexao:
            resultado = conexao.execute(
                text("""
                    DELETE FROM usuarios WHERE id = :id
                """),
                {"id": usuario_id}
            )

            if resultado.rowcount == 0:
                raise HTTPException(
                    status_code=404,
                    detail="Usuário não encontrado."
                )

        return {
            "mensagem": "Usuário excluído com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não é possível excluir este usuário porque existem registros vinculados."
        )

    except Exception as erro:
        print("ERRO AO EXCLUIR USUÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao excluir usuário."
        )


# ==========================================
# ARMÁRIOS
# ==========================================

@app.post("/armarios", status_code=201)
def cadastrar_armario(dados: ArmarioCreate):
    nome = dados.nome.strip()

    if not nome:
        raise HTTPException(
            status_code=400,
            detail="O nome do armário é obrigatório."
        )

    try:
        with engine.begin() as conexao:
            existente = conexao.execute(
                text("""
                    SELECT id FROM armarios WHERE nome = :nome
                """),
                {"nome": nome}
            ).first()

            if existente:
                raise HTTPException(
                    status_code=409,
                    detail="Já existe um armário com esse nome."
                )

            resultado = conexao.execute(
                text("""
                    INSERT INTO armarios
                    (nome, descricao, localizacao, capacidade, status)
                    VALUES
                    (:nome, :descricao, :localizacao, :capacidade, :status)
                """),
                {
                    "nome": nome,
                    "descricao": dados.descricao,
                    "localizacao": dados.localizacao,
                    "capacidade": dados.capacidade,
                    "status": dados.status
                }
            )

            novo_id = resultado.lastrowid

        return {
            "mensagem": "Armário cadastrado com sucesso!",
            "id": novo_id
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO CADASTRAR ARMÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao cadastrar armário."
        )


@app.get("/armarios")
def listar_armarios(busca: str = ""):
    try:
        with engine.connect() as conexao:
            armarios = conexao.execute(
                text("""
                    SELECT
                        id, nome, descricao, localizacao,
                        capacidade, status, data_cadastro
                    FROM armarios
                    WHERE nome LIKE :busca
                       OR localizacao LIKE :busca
                    ORDER BY id DESC
                """),
                {"busca": f"%{busca.strip()}%"}
            ).mappings().all()

        return [dict(armario) for armario in armarios]

    except Exception as erro:
        print("ERRO AO LISTAR ARMÁRIOS:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao listar armários."
        )


@app.put("/armarios/{armario_id}")
def editar_armario(armario_id: int, dados: ArmarioEditar):
    nome = dados.nome.strip()

    if not nome:
        raise HTTPException(
            status_code=400,
            detail="O nome do armário é obrigatório."
        )

    try:
        with engine.begin() as conexao:
            armario = conexao.execute(
                text("""
                    SELECT id FROM armarios WHERE id = :id
                """),
                {"id": armario_id}
            ).first()

            if not armario:
                raise HTTPException(
                    status_code=404,
                    detail="Armário não encontrado."
                )

            duplicado = conexao.execute(
                text("""
                    SELECT id FROM armarios
                    WHERE nome = :nome AND id != :id
                """),
                {"nome": nome, "id": armario_id}
            ).first()

            if duplicado:
                raise HTTPException(
                    status_code=409,
                    detail="Já existe outro armário com esse nome."
                )

            conexao.execute(
                text("""
                    UPDATE armarios
                    SET nome = :nome,
                        descricao = :descricao,
                        localizacao = :localizacao,
                        capacidade = :capacidade,
                        status = :status
                    WHERE id = :id
                """),
                {
                    "nome": nome,
                    "descricao": dados.descricao,
                    "localizacao": dados.localizacao,
                    "capacidade": dados.capacidade,
                    "status": dados.status,
                    "id": armario_id
                }
            )

        return {
            "mensagem": "Armário atualizado com sucesso!"
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO EDITAR ARMÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao editar armário."
        )
    
@app.patch("/armarios/{armario_id}/status")
def alterar_status_armario(
    armario_id: int,
    dados: ArmarioStatus
):
    try:
        with engine.begin() as conexao:
            armario = conexao.execute(
                text("""
                    SELECT id FROM armarios WHERE id = :id
                """),
                {"id": armario_id}
            ).first()

            if not armario:
                raise HTTPException(
                    status_code=404,
                    detail="Armário não encontrado."
                )

            conexao.execute(
                text("""
                    UPDATE armarios
                    SET status = :status
                    WHERE id = :id
                """),
                {
                    "status": dados.status,
                    "id": armario_id
                }
            )

        return {
            "mensagem": "Status atualizado com sucesso!",
            "status": dados.status
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO ALTERAR STATUS DO ARMÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao alterar status do armário."
        )


@app.delete("/armarios/{armario_id}")
def excluir_armario(armario_id: int):
    try:
        with engine.begin() as conexao:
            armario = conexao.execute(
                text("""
                    SELECT id FROM armarios WHERE id = :id
                """),
                {"id": armario_id}
            ).first()

            if not armario:
                raise HTTPException(
                    status_code=404,
                    detail="Armário não encontrado."
                )

            conexao.execute(
                text("""
                    DELETE FROM armarios WHERE id = :id
                """),
                {"id": armario_id}
            )

        return {
            "mensagem": "Armário excluído com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não é possível excluir este armário porque existem ferramentas vinculadas."
        )

    except Exception as erro:
        print("ERRO AO EXCLUIR ARMÁRIO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao excluir armário."
        )


# ==========================================
# FERRAMENTAS
# ==========================================


@app.post("/ferramentas", status_code=201)
def cadastrar_ferramenta(dados: FerramentaCreate):
    nome = dados.nome.strip()
    categoria = dados.categoria.strip()

    if not nome or not categoria:
        raise HTTPException(
            status_code=400,
            detail="Nome e categoria são obrigatórios."
        )

    try:
        with engine.begin() as conexao:
            if dados.armario_id is not None:
                armario = conexao.execute(
                    text("""
                        SELECT id, status FROM armarios WHERE id = :id
                    """),
                    {"id": dados.armario_id}
                ).mappings().first()

                if not armario:
                    raise HTTPException(
                        status_code=404,
                        detail="Armário não encontrado."
                    )

                if armario["status"] != "ativo":
                    raise HTTPException(
                        status_code=400,
                        detail="Não é possível vincular a ferramenta a um armário inativo."
                    )

            quantidade = dados.quantidade_total
            status = "disponivel" if quantidade > 0 else "indisponivel"

            resultado = conexao.execute(
                text("""
                    INSERT INTO ferramentas (
                        nome, categoria, descricao,
                        quantidade_total, quantidade_disponivel,
                        armario_id, status
                    )
                    VALUES (
                        :nome, :categoria, :descricao,
                        :quantidade_total, :quantidade_disponivel,
                        :armario_id, :status
                    )
                """),
                {
                    "nome": nome,
                    "categoria": categoria,
                    "descricao": dados.descricao,
                    "quantidade_total": quantidade,
                    "quantidade_disponivel": quantidade,
                    "armario_id": dados.armario_id,
                    "status": status
                }
            )

            novo_id = resultado.lastrowid

            registrar_atividade(
                conexao,
                f"Ferramenta cadastrada: {nome} (ID {novo_id}).",
                "cadastro"
            )

        return {
            "mensagem": "Ferramenta cadastrada com sucesso!",
            "id": novo_id
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não foi possível vincular a ferramenta ao armário informado."
        )

    except Exception as erro:
        print("ERRO AO CADASTRAR FERRAMENTA:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao cadastrar ferramenta."
        )



@app.get("/ferramentas")
def listar_ferramentas(busca: str = ""):
    try:
        with engine.connect() as conexao:
            ferramentas = conexao.execute(
                text("""
                    SELECT
                        f.id,
                        f.nome,
                        f.categoria,
                        f.descricao,
                        f.quantidade_total,
                        f.quantidade_disponivel,
                        f.armario_id,
                        a.nome AS armario_nome,
                        f.status
                    FROM ferramentas f
                    LEFT JOIN armarios a ON f.armario_id = a.id
                    WHERE f.nome LIKE :busca
                       OR f.categoria LIKE :busca
                    ORDER BY f.id DESC
                """),
                {"busca": f"%{busca.strip()}%"}
            ).mappings().all()

        return [dict(ferramenta) for ferramenta in ferramentas]

    except Exception as erro:
        print("ERRO AO LISTAR FERRAMENTAS:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao listar ferramentas."
        )


@app.put("/ferramentas/{ferramenta_id}")
def editar_ferramenta(
    ferramenta_id: int,
    dados: FerramentaEditar
):
    nome = dados.nome.strip()
    categoria = dados.categoria.strip()

    if not nome or not categoria:
        raise HTTPException(
            status_code=400,
            detail="Nome e categoria são obrigatórios."
        )

    try:
        with engine.begin() as conexao:
            ferramenta = conexao.execute(
                text("""
                    SELECT quantidade_total, quantidade_disponivel
                    FROM ferramentas
                    WHERE id = :id
                """),
                {"id": ferramenta_id}
            ).mappings().first()

            if not ferramenta:
                raise HTTPException(
                    status_code=404,
                    detail="Ferramenta não encontrada."
                )

            emprestadas = (
                ferramenta["quantidade_total"]
                - ferramenta["quantidade_disponivel"]
            )

            if dados.quantidade_total < emprestadas:
                raise HTTPException(
                    status_code=400,
                    detail="A quantidade total não pode ser menor que a quantidade atualmente emprestada."
                )

            if dados.armario_id is not None:
                armario = conexao.execute(
                    text("""
                        SELECT id, status FROM armarios WHERE id = :id
                    """),
                    {"id": dados.armario_id}
                ).mappings().first()

                if not armario:
                    raise HTTPException(
                        status_code=404,
                        detail="Armário não encontrado."
                    )

                if armario["status"] != "ativo":
                    raise HTTPException(
                        status_code=400,
                        detail="Não é possível vincular a ferramenta a um armário inativo."
                    )

            nova_disponibilidade = dados.quantidade_total - emprestadas
            novo_status = (
                "disponivel"
                if nova_disponibilidade > 0
                else "indisponivel"
            )

            conexao.execute(
                text("""
                    UPDATE ferramentas
                    SET nome = :nome,
                        categoria = :categoria,
                        descricao = :descricao,
                        quantidade_total = :quantidade_total,
                        quantidade_disponivel = :quantidade_disponivel,
                        armario_id = :armario_id,
                        status = :status
                    WHERE id = :id
                """),
                {
                    "nome": nome,
                    "categoria": categoria,
                    "descricao": dados.descricao,
                    "quantidade_total": dados.quantidade_total,
                    "quantidade_disponivel": nova_disponibilidade,
                    "armario_id": dados.armario_id,
                    "status": novo_status,
                    "id": ferramenta_id
                }
            )

        return {
            "mensagem": "Ferramenta atualizada com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não foi possível vincular a ferramenta ao armário informado."
        )

    except Exception as erro:
        print("ERRO AO EDITAR FERRAMENTA:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao editar ferramenta."
        )


@app.delete("/ferramentas/{ferramenta_id}")
def excluir_ferramenta(ferramenta_id: int):
    try:
        with engine.begin() as conexao:
            resultado = conexao.execute(
                text("""
                    DELETE FROM ferramentas WHERE id = :id
                """),
                {"id": ferramenta_id}
            )

            if resultado.rowcount == 0:
                raise HTTPException(
                    status_code=404,
                    detail="Ferramenta não encontrada."
                )

        return {
            "mensagem": "Ferramenta excluída com sucesso!"
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não é possível excluir esta ferramenta porque existem registros vinculados."
        )

    except Exception as erro:
        print("ERRO AO EXCLUIR FERRAMENTA:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao excluir ferramenta."
        )


# ==========================================
# LOCAÇÕES
# ==========================================

@app.post("/locacoes", status_code=201)
def cadastrar_locacao(dados: LocacaoCreate):

    if dados.previsao_devolucao < date.today():
        raise HTTPException(
            status_code=400,
            detail="A previsão de devolução não pode ser uma data passada."
        )

    try:
        with engine.begin() as conexao:

            usuario = conexao.execute(
                text("""
                    SELECT id, status
                    FROM usuarios
                    WHERE id = :id
                """),
                {"id": dados.usuario_id}
            ).mappings().first()

            if not usuario:
                raise HTTPException(
                    status_code=404,
                    detail="Usuário não encontrado."
                )

            if usuario["status"] != "ativo":
                raise HTTPException(
                    status_code=400,
                    detail="Não é possível realizar uma locação para um usuário bloqueado."
                )

            ferramenta = conexao.execute(
                text("""
                    SELECT id, quantidade_total, quantidade_disponivel
                    FROM ferramentas
                    WHERE id = :id
                    FOR UPDATE
                """),
                {"id": dados.ferramenta_id}
            ).mappings().first()

            if not ferramenta:
                raise HTTPException(
                    status_code=404,
                    detail="Ferramenta não encontrada."
                )

            if ferramenta["quantidade_disponivel"] < dados.quantidade:
                raise HTTPException(
                    status_code=400,
                    detail="Quantidade disponível insuficiente."
                )

            nova_quantidade = (
                ferramenta["quantidade_disponivel"] - dados.quantidade
            )

            novo_status = (
                "disponivel"
                if nova_quantidade > 0
                else "indisponivel"
            )

            resultado = conexao.execute(
                text("""
                    INSERT INTO locacoes (
                        usuario_id,
                        ferramenta_id,
                        quantidade,
                        previsao_devolucao,
                        observacoes,
                        status
                    )
                    VALUES (
                        :usuario_id,
                        :ferramenta_id,
                        :quantidade,
                        :previsao_devolucao,
                        :observacoes,
                        'ativa'
                    )
                """),
                {
                    "usuario_id": dados.usuario_id,
                    "ferramenta_id": dados.ferramenta_id,
                    "quantidade": dados.quantidade,
                    "previsao_devolucao": dados.previsao_devolucao,
                    "observacoes": dados.observacoes
                }
            )

            novo_id = resultado.lastrowid

            conexao.execute(
                text("""
                    UPDATE ferramentas
                    SET quantidade_disponivel = :quantidade,
                        status = :status
                    WHERE id = :id
                """),
                {
                    "quantidade": nova_quantidade,
                    "status": novo_status,
                    "id": dados.ferramenta_id
                }
            )

        return {
            "mensagem": "Locação cadastrada com sucesso!",
            "id": novo_id,
            "quantidade_disponivel": nova_quantidade
        }

    except HTTPException:
        raise

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Não foi possível registrar a locação. Verifique o usuário e a ferramenta."
        )

    except Exception as erro:
        print("ERRO AO CADASTRAR LOCAÇÃO:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao cadastrar locação."
        )


# ==========================================
# LISTAR E PESQUISAR LOCAÇÕES
# ==========================================

@app.get("/locacoes")
def listar_locacoes(busca: str = ""):

    try:
        with engine.begin() as conexao:

            conexao.execute(
                text("""
                    UPDATE locacoes
                    SET status = 'atrasada'
                    WHERE status = 'ativa'
                      AND previsao_devolucao < CURDATE()
                """)
            )

            locacoes = conexao.execute(
                text("""
                    SELECT
                        l.id,
                        l.usuario_id,
                        u.nome AS usuario_nome,
                        l.ferramenta_id,
                        f.nome AS ferramenta_nome,
                        l.quantidade,
                        l.data_locacao,
                        l.previsao_devolucao,
                        l.data_devolucao,
                        l.observacoes,
                        l.status
                    FROM locacoes l
                    INNER JOIN usuarios u
                        ON l.usuario_id = u.id
                    INNER JOIN ferramentas f
                        ON l.ferramenta_id = f.id
                    WHERE
                        u.nome LIKE :busca
                        OR f.nome LIKE :busca
                        OR CAST(l.id AS CHAR) LIKE :busca
                    ORDER BY l.id DESC
                """),
                {"busca": f"%{busca.strip()}%"}
            ).mappings().all()

        return [dict(locacao) for locacao in locacoes]

    except Exception as erro:
        print("ERRO AO LISTAR LOCAÇÕES:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao listar locações."
        )


# ==========================================
# DEVOLVER FERRAMENTA
# ==========================================

@app.post("/locacoes/{locacao_id}/devolver")
def devolver_locacao(locacao_id: int):

    try:
        with engine.begin() as conexao:

            locacao = conexao.execute(
                text("""
                    SELECT id, ferramenta_id, quantidade, status
                    FROM locacoes
                    WHERE id = :id
                    FOR UPDATE
                """),
                {"id": locacao_id}
            ).mappings().first()

            if not locacao:
                raise HTTPException(
                    status_code=404,
                    detail="Locação não encontrada."
                )

            if locacao["status"] == "concluida":
                raise HTTPException(
                    status_code=400,
                    detail="Esta locação já foi devolvida."
                )

            ferramenta = conexao.execute(
                text("""
                    SELECT id, quantidade_total, quantidade_disponivel
                    FROM ferramentas
                    WHERE id = :id
                    FOR UPDATE
                """),
                {"id": locacao["ferramenta_id"]}
            ).mappings().first()

            if not ferramenta:
                raise HTTPException(
                    status_code=404,
                    detail="Ferramenta vinculada à locação não encontrada."
                )

            nova_quantidade = (
                ferramenta["quantidade_disponivel"] + locacao["quantidade"]
            )

            if nova_quantidade > ferramenta["quantidade_total"]:
                raise HTTPException(
                    status_code=400,
                    detail="A devolução ultrapassaria a quantidade total cadastrada."
                )

            novo_status = (
                "disponivel"
                if nova_quantidade > 0
                else "indisponivel"
            )

            conexao.execute(
                text("""
                    UPDATE ferramentas
                    SET quantidade_disponivel = :quantidade,
                        status = :status
                    WHERE id = :id
                """),
                {
                    "quantidade": nova_quantidade,
                    "status": novo_status,
                    "id": locacao["ferramenta_id"]
                }
            )

            conexao.execute(
                text("""
                    UPDATE locacoes
                    SET data_devolucao = NOW(),
                        status = 'concluida'
                    WHERE id = :id
                """),
                {"id": locacao_id}
            )

        return {
            "mensagem": "Devolução realizada com sucesso!",
            "quantidade_disponivel": nova_quantidade
        }

    except HTTPException:
        raise

    except Exception as erro:
        print("ERRO AO DEVOLVER FERRAMENTA:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao registrar devolução."
        )


# ==========================================
# RELATÓRIOS EM JSON
# ==========================================

@app.get(
    "/relatorios",
    dependencies=[
        Depends(exigir_perfil("administrador", "supervisor"))
    ]
)
def obter_relatorios():
    try:
        with engine.begin() as conexao:

            conexao.execute(text("""
                UPDATE locacoes
                SET status = 'atrasada'
                WHERE status = 'ativa'
                  AND previsao_devolucao < CURDATE()
            """))

            resumo = conexao.execute(text("""
                SELECT
                    (SELECT COUNT(*) FROM ferramentas) AS total_ferramentas,
                    (SELECT COALESCE(SUM(quantidade_total), 0)
                     FROM ferramentas) AS quantidade_total_ferramentas,
                    (SELECT COALESCE(SUM(quantidade_disponivel), 0)
                     FROM ferramentas) AS quantidade_disponivel,
                    (SELECT COUNT(*) FROM usuarios) AS total_usuarios,
                    (SELECT COUNT(*) FROM armarios) AS total_armarios,
                    (SELECT COUNT(*) FROM locacoes) AS total_locacoes,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'ativa') AS locacoes_ativas,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'atrasada') AS locacoes_atrasadas,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'concluida') AS locacoes_concluidas
            """)).mappings().one()

            ferramentas = conexao.execute(text("""
                SELECT
                    f.id,
                    f.nome,
                    SUM(l.quantidade) AS quantidade_emprestada,
                    COUNT(l.id) AS total_locacoes
                FROM locacoes l
                INNER JOIN ferramentas f
                    ON f.id = l.ferramenta_id
                GROUP BY f.id, f.nome
                ORDER BY quantidade_emprestada DESC
                LIMIT 5
            """)).mappings().all()

            historico = conexao.execute(text("""
                SELECT
                    l.id,
                    u.nome AS usuario_nome,
                    f.nome AS ferramenta_nome,
                    l.quantidade,
                    l.data_locacao,
                    l.previsao_devolucao,
                    l.data_devolucao,
                    l.status
                FROM locacoes l
                INNER JOIN usuarios u
                    ON u.id = l.usuario_id
                INNER JOIN ferramentas f
                    ON f.id = l.ferramenta_id
                ORDER BY l.id DESC
                LIMIT 20
            """)).mappings().all()

        return {
            "resumo": dict(resumo),
            "ferramentas_mais_locadas": [
                dict(item) for item in ferramentas
            ],
            "historico": [
                dict(item) for item in historico
            ]
        }

    except Exception as erro:
        print(f"Erro ao gerar relatórios: {erro}")
        raise HTTPException(
            status_code=500,
            detail="Erro ao gerar relatórios."
        )


# ==========================================
# GERAR RELATÓRIO EM PDF
# ==========================================

@app.get("/relatorios/pdf")
def gerar_relatorio_pdf():
    try:
        with engine.begin() as conexao:

            # Atualizar locações atrasadas
            conexao.execute(text("""
                UPDATE locacoes
                SET status = 'atrasada'
                WHERE status = 'ativa'
                  AND previsao_devolucao < CURDATE()
            """))

            # Buscar indicadores
            resumo = conexao.execute(text("""
                SELECT
                    (SELECT COUNT(*) FROM ferramentas) AS total_ferramentas,
                    (SELECT COALESCE(SUM(quantidade_total), 0)
                     FROM ferramentas) AS quantidade_total_ferramentas,
                    (SELECT COALESCE(SUM(quantidade_disponivel), 0)
                     FROM ferramentas) AS quantidade_disponivel,
                    (SELECT COUNT(*) FROM usuarios) AS total_usuarios,
                    (SELECT COUNT(*) FROM armarios) AS total_armarios,
                    (SELECT COUNT(*) FROM locacoes) AS total_locacoes,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'ativa') AS locacoes_ativas,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'atrasada') AS locacoes_atrasadas,
                    (SELECT COUNT(*) FROM locacoes
                     WHERE status = 'concluida') AS locacoes_concluidas
            """)).mappings().one()

            # Buscar ferramentas mais locadas
            ferramentas = conexao.execute(text("""
                SELECT
                    f.nome,
                    SUM(l.quantidade) AS quantidade_emprestada,
                    COUNT(l.id) AS total_locacoes
                FROM locacoes l
                INNER JOIN ferramentas f
                    ON f.id = l.ferramenta_id
                GROUP BY f.id, f.nome
                ORDER BY quantidade_emprestada DESC
                LIMIT 5
            """)).mappings().all()

            # Buscar histórico das locações
            historico = conexao.execute(text("""
                SELECT
                    l.id,
                    u.nome AS usuario_nome,
                    f.nome AS ferramenta_nome,
                    l.quantidade,
                    l.data_locacao,
                    l.previsao_devolucao,
                    l.data_devolucao,
                    l.status
                FROM locacoes l
                INNER JOIN usuarios u
                    ON u.id = l.usuario_id
                INNER JOIN ferramentas f
                    ON f.id = l.ferramenta_id
                ORDER BY l.id DESC
                LIMIT 20
            """)).mappings().all()

        # ==========================================
        # FUNÇÕES AUXILIARES
        # ==========================================

        def seguro(valor):
            if valor is None:
                return "-"
            return html.escape(str(valor))

        def formatar_data(valor):
            if valor is None:
                return "-"

            if hasattr(valor, "strftime"):
                if hasattr(valor, "hour"):
                    return valor.strftime("%d/%m/%Y %H:%M")
                return valor.strftime("%d/%m/%Y")

            return seguro(valor)

        # ==========================================
        # FERRAMENTAS MAIS LOCADAS
        # ==========================================

        linhas_ferramentas = ""

        if ferramentas:
            for ferramenta in ferramentas:
                linhas_ferramentas += f"""
                    <tr>
                        <td>{seguro(ferramenta["nome"])}</td>
                        <td>{seguro(ferramenta["quantidade_emprestada"])}</td>
                        <td>{seguro(ferramenta["total_locacoes"])}</td>
                    </tr>
                """
        else:
            linhas_ferramentas = """
                <tr>
                    <td colspan="3">Nenhuma locação registrada.</td>
                </tr>
            """

        # ==========================================
        # HISTÓRICO DE LOCAÇÕES
        # ==========================================

        linhas_historico = ""

        if historico:
            for item in historico:
                status = {
                    "ativa": "Ativa",
                    "atrasada": "Atrasada",
                    "concluida": "Concluída"
                }.get(item["status"], item["status"])

                linhas_historico += f"""
                    <tr>
                        <td>{seguro(item["id"])}</td>
                        <td>{seguro(item["usuario_nome"])}</td>
                        <td>{seguro(item["ferramenta_nome"])}</td>
                        <td>{seguro(item["quantidade"])}</td>
                        <td>{formatar_data(item["data_locacao"])}</td>
                        <td>{formatar_data(item["previsao_devolucao"])}</td>
                        <td>{formatar_data(item["data_devolucao"])}</td>
                        <td>{seguro(status)}</td>
                    </tr>
                """
        else:
            linhas_historico = """
                <tr>
                    <td colspan="8">Nenhuma locação registrada.</td>
                </tr>
            """

        # ==========================================
        # TERMOS DE RESPONSABILIDADE
        # ==========================================

        termos_responsabilidade = ""

        if historico:
            for item in historico:
                nome_responsavel = seguro(item["usuario_nome"])
                nome_ferramenta = seguro(item["ferramenta_nome"])
                quantidade = seguro(item["quantidade"])
                id_locacao = seguro(item["id"])

                data_locacao = formatar_data(item["data_locacao"])
                data_prevista = formatar_data(
                    item["previsao_devolucao"]
                )

                termos_responsabilidade += f"""
                    <section class="termo">

                        <div class="termo-cabecalho">
                            <h1>EletroNiza</h1>
                            <p>Termo de Responsabilidade de Ferramentas</p>
                        </div>

                        <div class="numero-termo">
                            Termo referente à locação nº {id_locacao}
                        </div>

                        <h2>Identificação do responsável</h2>

                        <div class="dados-termo">
                            <p>
                                <strong>Nome do responsável:</strong>
                                {nome_responsavel}
                            </p>

                            <p>
                                <strong>Ferramenta:</strong>
                                {nome_ferramenta}
                            </p>

                            <p>
                                <strong>Quantidade retirada:</strong>
                                {quantidade}
                            </p>

                            <p>
                                <strong>Data da locação:</strong>
                                {data_locacao}
                            </p>

                            <p>
                                <strong>Previsão de devolução:</strong>
                                {data_prevista}
                            </p>
                        </div>

                        <h2>Termo de compromisso</h2>

                        <p class="texto-termo">
                            Eu, <strong>{nome_responsavel}</strong>,
                            identificado(a) como responsável pela locação
                            registrada no sistema EletroNiza, declaro que
                            recebi a ferramenta informada acima e assumo
                            a responsabilidade por sua guarda e conservação.
                        </p>

                        <p class="texto-termo">
                            Comprometo-me a devolver a ferramenta e a
                            quantidade indicada até a data prevista,
                            mantendo-a em boas condições de uso.
                        </p>

                        <p class="texto-termo">
                            Também me comprometo a comunicar imediatamente
                            ao responsável pelo setor qualquer dano,
                            problema ou ocorrência envolvendo a ferramenta
                            durante o período da locação.
                        </p>

                        <p class="texto-termo">
                            Declaro estar ciente de que a ferramenta
                            permanece sob minha responsabilidade até que
                            sua devolução seja registrada pelo sistema.
                        </p>

                        <div class="declaracao">
                            Declaro que li e estou de acordo com as
                            condições descritas neste termo.
                        </div>

                        <div class="assinatura">
                            <div class="linha-assinatura"></div>
                            <strong>{nome_responsavel}</strong>
                            <span>Assinatura do responsável</span>
                        </div>

                        <div class="data-assinatura">
                            Data da assinatura: ____/____/________
                        </div>

                        <div class="rodape-termo">
                            EletroNiza - Sistema de gerenciamento de ferramentas
                        </div>

                    </section>
                """
        else:
            termos_responsabilidade = """
                <section class="termo">
                    <h2>Termos de responsabilidade</h2>
                    <p>Não existem locações registradas para gerar termos.</p>
                </section>
            """

        # ==========================================
        # DATA DE GERAÇÃO
        # ==========================================

        data_geracao = date.today().strftime("%d/%m/%Y")

        # ==========================================
        # HTML DO PDF
        # ==========================================

        documento_html = f"""
        <!DOCTYPE html>
        <html lang="pt-br">

        <head>
            <meta charset="UTF-8">

            <style>

                body {{
                    font-family: Arial, sans-serif;
                    color: #32104f;
                    font-size: 12px;
                    margin: 0;
                }}

                .cabecalho {{
                    background-color: #32104f;
                    color: white;
                    padding: 22px;
                    text-align: center;
                    border-radius: 8px;
                }}

                .cabecalho h1 {{
                    margin: 0;
                    font-size: 25px;
                }}

                .cabecalho p {{
                    margin: 7px 0 0;
                    color: #eadbfa;
                }}

                .data {{
                    text-align: right;
                    color: #666;
                    margin: 15px 0;
                }}

                h2 {{
                    color: #49166b;
                    font-size: 17px;
                    margin-top: 25px;
                    border-bottom: 2px solid #eadbfa;
                    padding-bottom: 7px;
                }}

                .indicadores {{
                    width: 100%;
                    border-collapse: separate;
                    border-spacing: 7px;
                }}

                .indicadores td {{
                    background-color: #f5effb;
                    border: 1px solid #eadbfa;
                    padding: 13px 8px;
                    text-align: center;
                    width: 25%;
                }}

                .indicadores strong {{
                    display: block;
                    font-size: 21px;
                    color: #68219b;
                    margin-bottom: 5px;
                }}

                .indicadores span {{
                    color: #555;
                    font-size: 10px;
                }}

                table.dados {{
                    width: 100%;
                    border-collapse: collapse;
                    margin-top: 10px;
                }}

                table.dados th {{
                    background-color: #49166b;
                    color: white;
                    padding: 9px 7px;
                    text-align: left;
                }}

                table.dados td {{
                    border: 1px solid #ddd;
                    padding: 8px 7px;
                    color: #333;
                }}

                table.dados tr:nth-child(even) {{
                    background-color: #f5effb;
                }}

                .rodape {{
                    margin-top: 25px;
                    padding-top: 10px;
                    border-top: 1px solid #ddd;
                    text-align: center;
                    color: #777;
                    font-size: 10px;
                }}

                /* TERMO DE RESPONSABILIDADE */

                .termo {{
                    page-break-before: always;
                    page-break-inside: avoid;
                    color: #333;
                    padding: 10px 15px;
                    font-size: 13px;
                }}

                .termo-cabecalho {{
                    background-color: #32104f;
                    color: white;
                    text-align: center;
                    padding: 20px;
                    border-radius: 8px;
                }}

                .termo-cabecalho h1 {{
                    margin: 0;
                    font-size: 25px;
                }}

                .termo-cabecalho p {{
                    color: #eadbfa;
                    margin: 7px 0 0;
                    font-size: 13px;
                }}

                .numero-termo {{
                    text-align: right;
                    margin-top: 20px;
                    color: #666;
                    font-size: 11px;
                }}

                .termo h2 {{
                    color: #49166b;
                    font-size: 16px;
                    margin-top: 25px;
                    border-bottom: 2px solid #eadbfa;
                    padding-bottom: 7px;
                }}

                .dados-termo {{
                    background-color: #f5effb;
                    border: 1px solid #eadbfa;
                    padding: 12px 18px;
                    border-radius: 6px;
                    margin-top: 12px;
                }}

                .dados-termo p {{
                    margin: 8px 0;
                }}

                .texto-termo {{
                    text-align: justify;
                    line-height: 1.8;
                    margin: 15px 0;
                }}

                .declaracao {{
                    background-color: #f5effb;
                    border-left: 4px solid #68219b;
                    padding: 13px;
                    margin-top: 25px;
                    line-height: 1.6;
                }}

                .assinatura {{
                    width: 55%;
                    margin: 65px auto 0;
                    text-align: center;
                }}

                .linha-assinatura {{
                    border-top: 1px solid #333;
                    margin-bottom: 8px;
                }}

                .assinatura strong {{
                    display: block;
                    color: #32104f;
                    margin-bottom: 4px;
                }}

                .assinatura span {{
                    color: #666;
                    font-size: 11px;
                }}

                .data-assinatura {{
                    text-align: right;
                    margin-top: 35px;
                    color: #444;
                }}

                .rodape-termo {{
                    border-top: 1px solid #ddd;
                    margin-top: 35px;
                    padding-top: 10px;
                    text-align: center;
                    color: #777;
                    font-size: 10px;
                }}

            </style>
        </head>

        <body>

            <div class="cabecalho">
                <h1>EletroNiza</h1>
                <p>Relatório geral de gerenciamento</p>
            </div>

            <p class="data">
                Relatório gerado em: {data_geracao}
            </p>

            <h2>Resumo geral</h2>

            <table class="indicadores">
                <tr>
                    <td>
                        <strong>{resumo["total_ferramentas"]}</strong>
                        <span>Tipos de ferramentas</span>
                    </td>

                    <td>
                        <strong>{resumo["quantidade_total_ferramentas"]}</strong>
                        <span>Unidades cadastradas</span>
                    </td>

                    <td>
                        <strong>{resumo["quantidade_disponivel"]}</strong>
                        <span>Unidades disponíveis</span>
                    </td>

                    <td>
                        <strong>{resumo["total_usuarios"]}</strong>
                        <span>Usuários cadastrados</span>
                    </td>
                </tr>

                <tr>
                    <td>
                        <strong>{resumo["total_armarios"]}</strong>
                        <span>Armários cadastrados</span>
                    </td>

                    <td>
                        <strong>{resumo["total_locacoes"]}</strong>
                        <span>Total de locações</span>
                    </td>

                    <td>
                        <strong>{resumo["locacoes_ativas"]}</strong>
                        <span>Locações ativas</span>
                    </td>

                    <td>
                        <strong>{resumo["locacoes_atrasadas"]}</strong>
                        <span>Locações atrasadas</span>
                    </td>
                </tr>
            </table>

            <h2>Situação das locações</h2>

            <table class="dados">
                <thead>
                    <tr>
                        <th>Locações ativas</th>
                        <th>Locações atrasadas</th>
                        <th>Locações concluídas</th>
                    </tr>
                </thead>

                <tbody>
                    <tr>
                        <td>{resumo["locacoes_ativas"]}</td>
                        <td>{resumo["locacoes_atrasadas"]}</td>
                        <td>{resumo["locacoes_concluidas"]}</td>
                    </tr>
                </tbody>
            </table>

            <h2>Ferramentas mais locadas</h2>

            <table class="dados">
                <thead>
                    <tr>
                        <th>Ferramenta</th>
                        <th>Quantidade emprestada</th>
                        <th>Total de locações</th>
                    </tr>
                </thead>

                <tbody>
                    {linhas_ferramentas}
                </tbody>
            </table>

            <h2>Histórico de locações</h2>

            <table class="dados">
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Usuário</th>
                        <th>Ferramenta</th>
                        <th>Quantidade</th>
                        <th>Data da locação</th>
                        <th>Previsão de devolução</th>
                        <th>Data da devolução</th>
                        <th>Status</th>
                    </tr>
                </thead>

                <tbody>
                    {linhas_historico}
                </tbody>
            </table>

            <div class="rodape">
                EletroNiza - Sistema de gerenciamento de ferramentas
            </div>

            <!-- TERMOS DE RESPONSABILIDADE -->

            {termos_responsabilidade}

        </body>
        </html>
        """

        # ==========================================
        # CONVERTER HTML PARA PDF
        # ==========================================

        arquivo_pdf = pdfkit.from_string(
            documento_html,
            False,
            configuration=config_pdfkit,
            options={
                "encoding": "UTF-8",
                "page-size": "A4",
                "orientation": "Landscape",
                "margin-top": "12mm",
                "margin-right": "10mm",
                "margin-bottom": "15mm",
                "margin-left": "10mm",
                "footer-center": "Página [page] de [toPage]",
                "footer-font-size": "8"
            }
        )

        # ==========================================
        # ENTREGAR PDF PARA DOWNLOAD
        # ==========================================

        return Response(
            content=arquivo_pdf,
            media_type="application/pdf",
            headers={
                "Content-Disposition": (
                    'attachment; filename="relatorio_eletroniza.pdf"'
                )
            }
        )

    except Exception as erro:
        print("ERRO AO GERAR PDF:", repr(erro))
        raise HTTPException(
            status_code=500,
            detail="Erro ao gerar o relatório em PDF."
        )