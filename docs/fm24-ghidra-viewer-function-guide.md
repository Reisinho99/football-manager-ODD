# FMODD — Ghidra: funções da visualização FM24

O **VTable Inspector** de 4 de dezembro identificou cinco entradas de código executável no início da vtable `0x5604E38`: `0x244AB0`, `0x244730`, `0x2448A0`, `0x244840`, `0x2447B0`. São **RVAs** (endereços relativos ao início da imagem do `fm.exe`), não endereços absolutos.

## Como executar (Ghidra GUI)

1. Instala o Ghidra pela distribuição oficial e abre o programa localmente.
2. Cria um projeto e importa **o mesmo `fm.exe`** da instalação de FM24 que gerou o relatório. A versão do binário importa: se for outro build, estes RVAs podem não servir.
3. Abre o `fm.exe` no CodeBrowser e executa **Auto Analyze**. A primeira análise de um executável grande pode demorar e consumir bastante memória.
4. Abre **Window → Script Manager**. Adiciona a pasta `scripts/ghidra` do projeto às *Script Directories* e executa `fmodd_ghidra_viewer_functions.py`.
5. Escolhe a localização onde guardar o JSON. Podes guardar em `Documentos/FM ODD-Live-Diagnostics` ou noutro diretório de tua preferência.
6. Partilha apenas o JSON gerado. **Não precisas de enviar o executável `fm.exe`.**

## O que o script faz

- Utiliza `image_base + RVA` para localizar cada uma das cinco funções.
- Regista nome atribuído pelo Ghidra, início, tamanho aproximado, chamadas diretas, referências de entrada e um excerto limitado de pseudocódigo.
- **Não altera memória ou o jogo**, não corre as funções do FM24 e não exporta o binário completo.
- O pseudocódigo é uma interpretação estática que exige análise posterior. O script **não descobre automaticamente o marcador**.

## Como interpretar o resultado

Primeiro confirmar que as cinco funções são identificadas no mesmo build. Depois procurar, nas chamadas e pseudocódigo, acessos a campos do objeto da partida, referências à sessão e estruturas ligadas à apresentação do jogo. Se forem apenas construtores, destruidores ou rotinas administrativas, não continuar a presumir que o marcador está nelas: analisar então *quem cria/usa o objeto da visualização*.

Não são necessários mais jogos ou provas de golos até encontrarmos um caminho novo e verificável.

**Privacidade:** os excertos do relatório provêm de código do programa instalado no teu computador; revê o conteúdo antes de o partilhares.
