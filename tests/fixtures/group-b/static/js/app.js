const OPENAI_KEY = "__FAKE_OPENAI__";
fetch('https://api.openai.com/v1/chat/completions', { headers: { Authorization: `Bearer ${OPENAI_KEY}` } });
