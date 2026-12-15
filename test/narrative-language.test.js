import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanNarrative, riskShare } from '../src/scan/narrative.js';

// GDELT stubbed: artlist answers with the given articles, the timelines are empty.
async function narrativeOf(org, articles) {
  const realFetch = globalThis.fetch;
  const gap = process.env.GNOSIS_GDELT_GAP_MS;
  process.env.GNOSIS_GDELT_GAP_MS = '0';
  globalThis.fetch = async (url) => new Response(JSON.stringify(
    new URL(url).searchParams.get('mode') === 'artlist' ? { articles } : { timeline: [{ data: [] }] }));
  try {
    const { findings, facts } = await scanNarrative('example.com', org);
    return { risk: findings.find((f) => f.id === 'nar.risk'), facts };
  } finally {
    globalThis.fetch = realFetch;
    if (gap === undefined) delete process.env.GNOSIS_GDELT_GAP_MS; else process.env.GNOSIS_GDELT_GAP_MS = gap;
  }
}

const many = (n, language, title) => Array.from({ length: n }, (_, i) => ({ title: `${title} ${i}`, url: `https://news.example.org/${language}/${i}`, language }));

test('headlines in a language the risk terms cannot read are not a clean pass', async () => {
  const { risk, facts } = await narrativeOf('Only Chinese Co', many(8, 'Chinese', '公司被指控欺诈'));
  assert.equal(risk.status, 'info');
  assert.equal(risk.weight, 0);
  assert.match(risk.detail, /English/);
  assert.equal(facts.riskShare, null);
});

test('other-language headlines do not dilute the share of risky English ones', async () => {
  const { risk, facts } = await narrativeOf('Mixed Co', [
    ...many(3, 'English', 'Mixed Co faces fraud probe'),
    ...many(3, 'English', 'Mixed Co opens office'),
    ...many(30, 'German', 'Mixed Co eröffnet Büro'),
  ]);
  assert.equal(risk.status, 'fail');
  assert.match(risk.detail, /50% of recent English headlines/);
  assert.match(risk.detail, /30 headline\(s\) in other languages were not checked/);
  assert.equal(facts.riskShare, 0.5);
});

test('too few English headlines among many others are not judged', async () => {
  const { risk, facts } = await narrativeOf('Mostly German Co', [
    ...many(4, 'English', 'Mostly German Co opens office'),
    ...many(20, 'German', 'Betrugsverdacht'),
  ]);
  assert.equal(risk.status, 'info');
  assert.match(risk.detail, /4 of 24/);
  assert.equal(facts.riskShare, null);
});

test('English-only coverage reads as before', async () => {
  const { risk, facts } = await narrativeOf('English Co', many(6, 'English', 'English Co opens office'));
  assert.equal(risk.status, 'pass');
  assert.equal(risk.detail, 'Few recent headlines carry risk language.');
  assert.equal(facts.riskShare, 0);
});

const titled = (language, titles) => titles.map((title, i) => ({ title, url: `https://news.example.org/${language}/${i}`, language }));

test('Russian headlines are checked for Russian risk language', async () => {
  const { risk, facts } = await narrativeOf('Russian Fraud Co', many(8, 'Russian', 'Компания обвиняется в мошенничестве'));
  assert.equal(risk.status, 'fail');
  assert.match(risk.detail, /100% of recent Russian headlines/);
  assert.equal(facts.riskShare, 1);
  assert.ok(facts.riskHeadlines.length);
});

test('Russian risk terms match their inflected forms', () => {
  for (const title of [
    'Мошенники похитили деньги клиентов', 'Суд принял иск к компании', 'Компании грозят иски на миллиард', 'Акционеры подали в суд на компанию',
    'Произошла утечка данных', 'После утечек сменили пароли', 'Хакеры взломали сайт компании', 'Возбуждено уголовное дело',
    'Начато расследование', 'В офисе прошли обыски', 'Директора обвинили в хищении', 'Громкий скандал вокруг компании',
    'Компания объявила о банкротстве', 'Массовые увольнения в компании', 'Сокращение штата началось', 'Компания попала под санкции',
    'Подсанкционный банк', 'Компанию оштрафовали', 'ФАС назначила штраф', 'Вирус-вымогатель атаковал серверы', 'Клиенты сообщают о сбоях',
    'Обвал акций компании', 'На грани краха', 'Эмитент объявил дефолт', 'ЦБ отозвал лицензию у банка', 'Топ-менеджер получал взятки', 'УТЕЧКА: подробности',
  ]) assert.equal(riskShare([title]).hits.length, 1, title);
});

test('ordinary Russian words that only look like risk terms do not match', () => {
  const titles = [
    'Искусственный интеллект в компании', 'Компания искала сотрудников', 'Мэрия санкционировала фестиваль', 'Штрафной удар решил матч',
    'Производство крахмала выросло', 'Отзывы клиентов о компании', 'Компания взяла новый курс', 'Скандинавский рынок', 'Сборка нового офиса',
  ];
  assert.deepEqual(riskShare(titles).hits, []);
});

test('a mix of English and Russian coverage says both were read', async () => {
  const { risk, facts } = await narrativeOf('Two Language Co', [
    ...titled('English', ['Two Language Co opens office', 'Two Language Co hires', 'Two Language Co expands']),
    ...titled('Russian', ['Компания открыла офис', 'Компания наняла людей', 'Компания растёт']),
    ...titled('German', ['Two Language Co eröffnet Büro']),
  ]);
  assert.equal(risk.status, 'pass');
  assert.equal(risk.detail, 'Few recent English and Russian headlines carry risk language. 1 headline(s) in other languages were not checked.');
  assert.equal(facts.riskShare, 0);
});
