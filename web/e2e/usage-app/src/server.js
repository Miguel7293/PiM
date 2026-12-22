const express = require('express');
const moment = require('moment');
const { requireUser } = require('./modules/authentication/providers/enterprise-single-sign-on/implementation-with-a-very-long-directory-name/token-verification-middleware/verify-enterprise-token');
const { exportSettings } = require('./admin/settings');

const app = express();
app.get('/time', (req, res) => res.send(moment().format()));
app.get('/settings', requireUser, (req, res) => res.send(exportSettings({ theme: 'dark' })));
app.listen(3000);
