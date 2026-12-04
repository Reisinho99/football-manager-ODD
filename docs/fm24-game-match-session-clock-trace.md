# FM24: seguir o código que usa o relógio de GAME_MATCH_SESSION

## Observação factual

No teste `fmodd_game_match_relationships_20261204_061500.json`, o campo `GAME_MATCH_SESSION+0xB8` mudou de 3835 para 4691, e `+0xE8` de 2319 para 2323. Os dois objetos `GAME_MATCH` alcançados por `session+0x40` e `attended+0x08` ficaram em 0 ticks e 0–0.

O relatório do VTable Inspector identificou a vtable de `GAME_MATCH_SESSION` em RVA `0x5604F08`, com **30 funções executáveis consecutivas**. Não está provado que alguma dessas funções escreva o relógio. O procedimento seguinte investiga essas funções e alguns dos seus destinos diretos.

## O que já foi preparado

`scripts/ghidra/fmodd_ghidra_session_clock.py` é um script de **análise estática, apenas leitura** para o Ghidra. Investiga:

- As 30 funções observadas na tabela da sessão e, no máximo, 100 funções no total, incluindo até dez funções diretamente chamadas por cada função inicial.
- Instruções com operandos de memória que mencionem deslocamentos hexadecimais `0xB8` e `0xE8`.
- Referências de entrada e excertos limitados de pseudocódigo apenas nas funções com pistas.

O script **não identifica automaticamente o escritor**: um acesso a `+0xB8` pode pertencer a outro objeto, e uma instrução pode ser apenas leitura. Não inspeciona todo o programa e não é um breakpoint de escrita. Se não encontrar nada, poderemos investigar os chamadores ou usar uma técnica dinâmica controlada.

## Como executar no PC

1. Instala o [Ghidra oficial](https://ghidra-sre.org/) e cria um projeto.
2. Importa **o mesmo `fm.exe` do FM24** utilizado nos relatórios. É essencial utilizar a mesma versão do executável; endereços relativos variam entre versões.
3. No CodeBrowser, aceita **Auto Analyze**.
4. Em **Window → Script Manager**, adiciona a pasta `scripts/ghidra` do repositório, e executa `fmodd_ghidra_session_clock.py`.
5. Escolhe um ficheiro de saída JSON e envia apenas esse relatório para análise.

Não é necessário jogar outra partida ou marcar golos. A análise é feita sobre o executável instalado, não sobre o processo em execução. **Não envies o `fm.exe`**, nem o código do jogo completo.

O binário do FM24 pode conter secções relocadas ou protegidas; nem sempre a análise do ficheiro em disco permite ver o código que corre efetivamente. Nesse caso, o relatório deve indicar as funções não definidas, em vez de concluirmos que não existe um escritor do relógio.

## Critério de progresso

1. Confirmar que os métodos da vtable podem ser analisados na versão do jogo.
2. Distinguir acessos ao deslocamento `0xB8` que realmente utilizam o ponteiro `GAME_MATCH_SESSION`.
3. Distinguir **escritas** de leituras.
4. Investigar quem fornece dados a essas escritas e se há referências ao estado de jogo ou aos golos.

Não vamos anunciar qualquer marcador ao vivo até existir validação independente dos valores no jogo.
