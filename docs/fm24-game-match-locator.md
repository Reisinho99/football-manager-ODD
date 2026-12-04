# FMODD GAME_MATCH Locator — estudo do FM24

Baseado nos offsets publicados por Philip Armstead no projeto GPLv3 [FM-24 Match Harness](https://github.com/PhilipArmstead/FM-24-Match-Harness), nomeadamente em `src/dll/game.h` e `src/dll/match.c`.

## Hipótese a testar

No motor do FM24, `GAME_MATCH` usa a vtable relativa `0x56083C8`; o ponteiro para a equipa da casa está em `+0xCDF8`, o visitante em `+0xCE00`, e os golos em cada `MATCH_TEAM+0x248` (u8). O contador do relógio está em `GAME_MATCH+0x9E8`, quatro ticks por segundo, e o indicador de fim em `+0xAA4` bit 2.

O Match Harness **lê estes campos em simulações próprias**; não confirma que o objeto correspondente exista no mesmo formato durante a transmissão do jogo no relvado.

## Método

1. Abrir o FM24 de build compatível e identificar `MATCH_SESSION_MANAGER` pela vtable conhecida.
2. Inspecionar apenas as sessões e os seus viewers, e a lista do treinador humano conhecida do Harness (`RVA 0x6374488`, vetor em `holder+0x130`). Os itens desta última lista apontam para cópias de `FIXTURE`, e não são considerados `GAME_MATCH` sem prova.
3. Inspecionar referências diretas próximas desses objetos.
4. Apenas na ausência de candidato validável, procurar a vtable `GAME_MATCH` em páginas privadas legíveis, com limites de 384 MiB de leitura, 128 MiB por região, blocos de 512 KiB e 16 cabeçalhos candidatos.
5. Validar os ponteiros das equipas, contadores entre 0 e 30, relógio até 180 minutos e flag finalizada. O relatório retira os endereços absolutos.

## Execução

Extrai o ZIP completo produzido por **FMODD GAME_MATCH Locator Windows**. Com o relvado de uma partida em pausa, executa `ABRIR-GAME-MATCH-LOCATOR.cmd` e prime Enter. O JSON é guardado em `Documentos/FMODD-Live-Diagnostics`.

### Segurança e interpretação

Este é um leitor **read-only**, sem injeção, sem escrita, sem execução do motor e sem publicação automática de golos. Um candidato plausível **não é um marcador ao vivo confirmado**: exige associação rigorosa à partida acompanhada e validação de transições, sobretudo golos anulados. Limites de memória podem deixar de fora objetos legítimos; um relatório vazio não demonstra ausência do objeto.

Este projeto não copia código do Harness; utiliza apenas informações estruturais publicadas pelo autor e atribui-lhe a descoberta.
