# DropZone - Seu Servidor de Arquivos Pessoal

 <!-- Substitua pelo link de uma captura de tela do seu projeto -->

DropZone é um servidor de arquivos pessoal, auto-hospedado, construído com Flask e uma interface web moderna. Ele permite que você gerencie e compartilhe seus arquivos facilmente em sua rede local, com suporte a múltiplos usuários, pré-visualização de arquivos, modo festa e muito mais.

## ✨ Funcionalidades

- **Interface Moderna e Responsiva:** UI limpa e agradável que funciona em desktops e dispositivos móveis.
- **Upload por Arrastar e Soltar:** Envie arquivos e pastas inteiras (com estrutura) simplesmente arrastando-os para a janela do navegador.
- **Gerenciamento Completo:** Crie, renomeie, apague, mova, compacte e descompacte arquivos e pastas diretamente pela interface.
- **Suporte a Múltiplos Usuários:** Crie contas de usuário individuais, cada uma com seu próprio espaço de armazenamento.
- **Painel de Administração:** Gerencie usuários, altere senhas e ative/desative o "Modo Festa".
- **Pré-visualização de Arquivos:** Visualize imagens, PDFs, arquivos de texto e vídeos diretamente no navegador.
- **Galeria de Imagens:** Navegue por todas as imagens de uma pasta em um carrossel interativo.
- **Ações em Lote:** Selecione múltiplos arquivos para baixar ou apagar de uma só vez.
- **Login por QR Code:** Acesse sua conta rapidamente em seu celular escaneando um QR Code pessoal.
- **Modo Festa:** Ative um modo especial que permite que convidados enviem arquivos para uma pasta compartilhada temporária.
- **Temas Claro e Escuro:** Alterne entre os temas para melhor conforto visual.
- **Segurança:** Proteção contra ataques CSRF implementada.
- **Empacotado:** Pode ser facilmente empacotado em um único executável para distribuição.

## 🚀 Instalação e Execução

Para rodar o projeto em um ambiente de desenvolvimento, siga estes passos:

1.  **Clone o repositório:**
    ```bash
    git clone <url-do-seu-repositorio>
    cd Servidor-de-Arquivos
    ```

2.  **Crie e ative um ambiente virtual (recomendado):**
    ```bash
    # Windows
    python -m venv venv
    .\venv\Scripts\activate

    # macOS/Linux
    python3 -m venv venv
    source venv/bin/activate
    ```

3.  **Instale as dependências:**
    (Certifique-se de ter criado o arquivo `requirements.txt` com `pip freeze > requirements.txt`)
    ```bash
    pip install -r requirements.txt
    ```

4.  **Execute a aplicação:**
    ```bash
    python app.py
    ```
    Na primeira execução, um usuário `admin` com a senha `admin` será criado automaticamente. Acesse `http://127.0.0.1:5000` no seu navegador para começar.

## 📦 Empacotando com PyInstaller

Para criar um executável `.exe` que pode ser executado em outros computadores Windows sem a necessidade de instalar Python:

1.  **Instale o PyInstaller:**
    ```bash
    pip install pyinstaller pyinstaller-hooks-contrib
    ```

2.  **(Opcional) Crie um ícone:**
    Converta o arquivo `static/icon.png` para o formato `.ico` usando uma ferramenta online e salve-o como `icon.ico` na raiz do projeto.

3.  **Use o arquivo de especificação:**
    O projeto já inclui um arquivo `DropZone.spec` configurado para incluir as pastas `templates` e `static`.

4.  **Gere o executável:**
    No terminal, na pasta raiz do projeto, execute:
    ```bash
    pyinstaller DropZone.spec
    ```

5.  **Encontre o resultado:**
    O executável e todos os arquivos necessários estarão na pasta `dist/DropZone`.

## 🛠️ Tecnologias Utilizadas

- **Backend:** Flask, Flask-SocketIO, Flask-SQLAlchemy, Flask-Login, Waitress
- **Frontend:** HTML5, CSS3 (com variáveis), JavaScript (Vanilla)
- **Empacotamento:** PyInstaller