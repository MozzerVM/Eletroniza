
# 💜 EletroNiza

Sistema de gerenciamento de ferramentas e armários para laboratórios e oficinas.

## 📌 Sobre o projeto

O EletroNiza foi desenvolvido para facilitar o controle de ferramentas, armários, usuários, locações e devoluções.

O objetivo é organizar as movimentações, acompanhar a disponibilidade dos materiais e melhorar o gerenciamento dos recursos.

## 🎯 Funcionalidades

- Login e controle de acesso por perfil.
- Cadastro e gerenciamento de usuários.
- Cadastro e gerenciamento de armários.
- Cadastro e gerenciamento de ferramentas.
- Controle de quantidade e disponibilidade.
- Registro de locações.
- Registro de devoluções.
- Consulta ao histórico de movimentações.
- Geração de relatórios em PDF.
- Configurações do sistema.

## 👥 Perfis de acesso

| Perfil | Permissões |
|---|---|
| Administrador | Gerenciamento geral do sistema |
| Supervisor | Supervisão, ferramentas, armários e relatórios |
| Operador | Consulta, locações e devoluções |

## 🛠️ Tecnologias utilizadas

- Python
- FastAPI
- MySQL
- HTML
- CSS
- JavaScript

## 📁 Estrutura do projeto

```text
Eletroniza/
├── html/
├── css/
├── js/
├── main.py
├── requirements.txt
├── .gitignore
├── .env.example
├── banco_eletroNiza.sql
└── README.md
```

## ⚙️ Configuração

1. Clone o repositório.
2. Instale as dependências com:

```bash
pip install -r requirements.txt
```

3. Configure as variáveis de ambiente no arquivo `.env`.
4. Crie o banco de dados MySQL utilizando a estrutura disponibilizada em `banco_eletroNiza.sql`.
5. Execute a aplicação FastAPI.

## 🔐 Segurança

As credenciais e chaves privadas são armazenadas em variáveis de ambiente e não devem ser publicadas no GitHub.

## 📋 Limitações da versão

Esta versão não possui aplicativo próprio para celular, integração com leitores de código de barras ou QR Code, controle físico automático dos armários ou envio automático de notificações por WhatsApp.

## 👨‍💻 Desenvolvimento

Projeto desenvolvido como atividade acadêmica, com apoio de ferramentas de Inteligência Artificial durante o processo de desenvolvimento e validação.

## 📌 Status

Projeto em fase de finalização e preparação para publicação.
