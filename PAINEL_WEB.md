# Painel web — configuração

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

## Observações importantes

As senhas são armazenadas com PBKDF2-HMAC-SHA256 e salt individual. As chaves Fish Audio são criptografadas no servidor; nunca são devolvidas ao navegador. A base SQLite precisa estar em disco persistente e com acesso restrito ao processo do bot.

A integração atual do TTS carrega a configuração da conta indicada por `SONS_TTS_USER_ID`. Isso permite validar o painel e usar um perfil por instância do bot. O vínculo automático de várias contas a várias lives ainda depende do gerenciador multi-live; não configure uma única instância compartilhada com o ID de uma conta se a intenção for que cada live use automaticamente o perfil de seu próprio dono.

O Firebase de economia permanece separado e não é usado para armazenar senhas ou chaves do painel.
