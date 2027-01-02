/**
 * Tela Inicial Executiva (#inicio) — Release v2.3.
 * Landing page enxuta de dobra única no desktop com Hero, 3 cards horizontais
 * ("Por onde começar") e faixa discreta de credibilidade + link para Metodologia GRC.
 * Constrói 100% do DOM via document.createElement e textContent.
 */

const CARDS_NAVEGACAO = Object.freeze([
  {
    tab: 'simulador',
    numero: '1',
    titulo: '1. Simulador de Crise',
    descricao:
      'Fluxo em 5 etapas com Termômetro ANPD em tempo real, Ata Executiva e sincronização opcional com Jira e Miro.',
    cta: 'Abrir Simulador →',
  },
  {
    tab: 'tabletop',
    numero: '2',
    titulo: '2. Desafio Tabletop & Jogos',
    descricao:
      'Cenários cronometrados, Quiz Situacional e Pareamento de Frameworks gerados dinamicamente.',
    cta: 'Praticar agora →',
  },
  {
    tab: 'acervo',
    numero: '3',
    titulo: '3. Acervo & Correlação',
    descricao:
      'Base histórica filtrável com Mapa Mundi SVG, glossário integrado e integridade SHA-256.',
    cta: 'Explorar Acervo →',
  },
]);

const BADGES_CREDIBILIDADE = Object.freeze([
  'Res. CD/ANPD nº 15/2024',
  'Zero Dependências',
  'CSP Estrita',
  'Testes Automatizados',
]);

/**
 * Monta a tela inicial executiva em `#inicio-root`.
 */
export function montarHome({ root, store, onOpenMetodologia }) {
  if (!root || !store) {
    return null;
  }

  root.replaceChildren();

  const shell = document.createElement('div');
  shell.className = 'home-shell';

  // Bloco Principal (Hero)
  const hero = document.createElement('section');
  hero.className = 'home-hero card';
  hero.setAttribute('aria-labelledby', 'home-hero-title');

  const eyebrow = document.createElement('p');
  eyebrow.className = 'home-eyebrow';
  eyebrow.textContent = 'Observatório CTI & GRC • Plataforma Executiva';

  const heroTitle = document.createElement('h1');
  heroTitle.id = 'home-hero-title';
  heroTitle.className = 'home-hero-title';
  heroTitle.textContent = 'Decisão regulatória e resposta a crises cibernéticas na prática.';

  const heroSubtitle = document.createElement('p');
  heroSubtitle.className = 'home-hero-subtitle';
  heroSubtitle.textContent =
    'Simule o enquadramento de incidentes na Res. CD/ANPD nº 15/2024, correlacione MITRE ATT&CK, NIST CSF 2.0 e COBIT 2019 e gere Atas Executivas rastreáveis.';

  const heroActions = document.createElement('div');
  heroActions.className = 'home-hero-actions';

  const btnSimular = document.createElement('button');
  btnSimular.type = 'button';
  btnSimular.className = 'btn btn-primary home-cta-btn';
  btnSimular.textContent = 'Simular um Incidente';
  btnSimular.addEventListener('click', () => {
    store.setTab('simulador');
  });

  const btnTestar = document.createElement('button');
  btnTestar.type = 'button';
  btnTestar.className = 'btn btn-secondary home-cta-btn';
  btnTestar.textContent = 'Testar Conhecimentos';
  btnTestar.addEventListener('click', () => {
    store.setTab('tabletop');
  });

  heroActions.appendChild(btnSimular);
  heroActions.appendChild(btnTestar);

  hero.appendChild(eyebrow);
  hero.appendChild(heroTitle);
  hero.appendChild(heroSubtitle);
  hero.appendChild(heroActions);
  shell.appendChild(hero);

  // Seção "Por onde começar" — 3 cards horizontais
  const startSection = document.createElement('section');
  startSection.className = 'home-start';
  startSection.setAttribute('aria-labelledby', 'home-start-heading');

  const startHeading = document.createElement('h2');
  startHeading.id = 'home-start-heading';
  startHeading.className = 'home-start-heading';
  startHeading.textContent = 'Por onde começar';
  startSection.appendChild(startHeading);

  const cardsGrid = document.createElement('div');
  cardsGrid.className = 'home-cards-grid';

  for (const item of CARDS_NAVEGACAO) {
    const cardBtn = document.createElement('button');
    cardBtn.type = 'button';
    cardBtn.className = 'home-card card';
    cardBtn.setAttribute('data-home-tab', item.tab);

    const cardTop = document.createElement('div');
    cardTop.className = 'home-card-top';

    const numBadge = document.createElement('span');
    numBadge.className = 'home-card-num';
    numBadge.setAttribute('aria-hidden', 'true');
    numBadge.textContent = item.numero;

    const cardTitle = document.createElement('span');
    cardTitle.className = 'home-card-title';
    cardTitle.textContent = item.titulo;

    cardTop.appendChild(numBadge);
    cardTop.appendChild(cardTitle);

    const cardDesc = document.createElement('span');
    cardDesc.className = 'home-card-desc';
    cardDesc.textContent = item.descricao;

    const cardCta = document.createElement('span');
    cardCta.className = 'home-card-cta';
    cardCta.textContent = item.cta;

    cardBtn.appendChild(cardTop);
    cardBtn.appendChild(cardDesc);
    cardBtn.appendChild(cardCta);

    cardBtn.addEventListener('click', () => {
      store.setTab(item.tab);
    });

    cardsGrid.appendChild(cardBtn);
  }

  startSection.appendChild(cardsGrid);
  shell.appendChild(startSection);

  // Faixa discreta de credibilidade (portfólio)
  const credBar = document.createElement('aside');
  credBar.className = 'home-cred-bar';
  credBar.setAttribute('aria-label', 'Credenciais técnicas e base normativa');

  const badgesWrap = document.createElement('div');
  badgesWrap.className = 'home-cred-badges';

  for (const label of BADGES_CREDIBILIDADE) {
    const badge = document.createElement('span');
    badge.className = 'home-cred-badge';
    badge.textContent = label;
    badgesWrap.appendChild(badge);
  }

  const metodologiaBtn = document.createElement('button');
  metodologiaBtn.type = 'button';
  metodologiaBtn.className = 'btn-link-subtle home-cred-link';
  metodologiaBtn.textContent = 'Metodologia GRC & Vigência';
  metodologiaBtn.addEventListener('click', () => {
    if (typeof onOpenMetodologia === 'function') {
      onOpenMetodologia(metodologiaBtn);
    } else {
      window.dispatchEvent(
        new CustomEvent('grc:open-drawer', { detail: { drawer: 'metodologia' } })
      );
    }
  });

  credBar.appendChild(badgesWrap);
  credBar.appendChild(metodologiaBtn);
  shell.appendChild(credBar);

  root.appendChild(shell);

  return { root };
}
