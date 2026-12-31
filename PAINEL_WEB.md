# Painel web — configuração

O painel agora está embutido diretamente em `chat.py`; não é necessário enviar um arquivo `painel_web.py`. O servidor Flask escuta na porta `32843` (`0.0.0.0`).

O painel é servido pelo mesmo Flask do bot:

- `/cadastro`: criar conta
- `/login`: entrar
- `/painel`: salvar a chave Fish Audio e selecionar vozes
- `/sair`: encerrar sessão

## Variáveis necessárias na Altare

Configure antes de publicar:

- `SONS_SECRET_KEY`: segredo aleatório com pelo menos 32 caracteres. Mantenha o mesmo valor entre reinicializações. Ele assina sessões e deriva a chave de criptografia da API key.
- `SONS_USERS_DB`: caminho do SQLite em armazenamento persistente, por exemplo `/data/usuarios_web.sqlite3`. Se omitido, usa `data/usuarios_web.sqlite3` no diretório de execução.
- `SONS_COOKIE_SECURE=1`: recomendado quando o painel é acessado por HTTPS. Para testes locais sem HTTPS, use `0`.
- `SONS_TTS_USER_ID`: ID da conta exibido no painel que esta instância do worker deve usar para o TTS.

A biblioteca `cryptography` precisa estar instalada para criptografar e descriptografar as chaves Fish Audio. O painel recusa salvar a chave se `SONS_SECRET_KEY` não estiver configurada.

## Chave Fish Audio com dotenv

O `chat.py` carrega automaticamente um arquivo `.env` localizado na mesma pasta do script. Para configurar:

1. Copie `.env.example` para `.env`.
2. Edite `.env` e substitua `COLOQUE_SUA_CHAVE_AQUI` pela sua chave Fish Audio.
3. Instale as dependências com `pip install -r requirements.txt`.

Exemplo do conteúdo de `.env`:

```env
FISH_API_KEY=sua_chave_real_aqui
```

O arquivo `.env` está no `.gitignore` e não deve ser enviado ao GitHub. O repositório contém somente `.env.example`, sem nenhuma chave real. Na Altare, também é possível definir `FISH_API_KEY` diretamente nas variáveis de ambiente; elas têm prioridade sobre o valor do arquivo `.env`.

## Observações importantes

As senhas são armazenadas com PBKDF2-HMAC-SHA256 e salt individual. As chaves Fish Audio são criptografadas no servidor; nunca são devolvidas ao navegador. A base SQLite precisa estar em disco persistente e com acesso restrito ao processo do bot.

A integração atual do TTS carrega a configuração da conta indicada por `SONS_TTS_USER_ID`. Isso permite validar o painel e usar um perfil por instância do bot. O vínculo automático de várias contas a várias lives ainda depende do gerenciador multi-live; não configure uma única instância compartilhada com o ID de uma conta se a intenção for que cada live use automaticamente o perfil de seu próprio dono.

O Firebase de economia permanece separado e não é usado para armazenar senhas ou chaves do painel.

## Fonte de navegador do OBS por live

Use uma URL diferente para cada transmissão:

```text
https://SEU_DOMINIO/obs?v=ID_DA_LIVE
```

O parâmetro `v` deve ser o ID de 11 caracteres da transmissão do YouTube. O WebSocket, a fila de sons, a fila de TTS e o endpoint de áudio usam esse mesmo ID. Assim, uma fonte configurada para uma live não recebe eventos destinados a outra. Os endpoints auxiliares também aceitam o parâmetro, por exemplo `/api/status?v=ID_DA_LIVE` e `/api/proximo?v=ID_DA_LIVE`.

**Limite atual:** esta alteração separa as conexões e filas do OBS, mas o processo principal do bot ainda monitora uma live por vez. Para processar várias lives simultaneamente, ainda será necessário implementar o gerenciador de workers multi-live e associar cada worker à conta do painel correspondente.
