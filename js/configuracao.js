
document.addEventListener("DOMContentLoaded", () => {

    const campos = [
        "nome-sistema",
        "descricao",
        "tema",
        "graficos",
        "prazo",
        "limite",
        "renovacoes",
        "justificativa",
        "pendentes",
        "email",
        "antecedencia",
        "sessao"
    ];

    const chave = "eletroNizaConfiguracoes";

    const padroes = {
        "nome-sistema": "EletroNiza",
        "descricao": "Gestão inteligente de laboratórios e oficinas.",
        "tema": "roxo",
        "graficos": true,
        "prazo": "30",
        "limite": "5",
        "renovacoes": true,
        "justificativa": false,
        "pendentes": true,
        "email": true,
        "antecedencia": "3",
        "sessao": "24"
    };

    function obterValores() {
        const configuracoes = {};

        campos.forEach(id => {
            const campo = document.getElementById(id);

            if (!campo) return;

            configuracoes[id] = campo.type === "checkbox"
                ? campo.checked
                : campo.value;
        });

        return configuracoes;
    }

    function aplicarTema(tema) {
        if (tema === "claro" || tema === "escuro") {
            document.body.setAttribute("data-tema", tema);
        } else {
            document.body.removeAttribute("data-tema");
        }
    }

    function aplicarValores(configuracoes) {
        campos.forEach(id => {
            const campo = document.getElementById(id);

            if (!campo || configuracoes[id] === undefined) return;

            if (campo.type === "checkbox") {
                campo.checked = configuracoes[id];
            } else {
                campo.value = configuracoes[id];
            }
        });

        aplicarTema(configuracoes.tema || "roxo");
    }

    // CARREGAR CONFIGURAÇÕES
    const salvas = localStorage.getItem(chave);

    if (salvas) {
        try {
            aplicarValores({
                ...padroes,
                ...JSON.parse(salvas)
            });
        } catch (erro) {
            aplicarValores(padroes);
        }
    } else {
        aplicarValores(padroes);
    }

    // MUDAR TEMA AUTOMATICAMENTE
    const seletorTema = document.getElementById("tema");

    seletorTema.addEventListener("change", () => {
        aplicarTema(seletorTema.value);
    });

    // SALVAR CONFIGURAÇÕES
    const botaoSalvar = document.querySelector(
        'main section:last-of-type button[type="submit"]'
    );

    botaoSalvar.addEventListener("click", () => {
        const configuracoes = obterValores();

        localStorage.setItem(chave, JSON.stringify(configuracoes));

        aplicarTema(configuracoes.tema);

        alert("Configurações salvas com sucesso!");
    });

    // RESTAURAR PADRÕES
    const botaoRestaurar = document.querySelector(
        'main section:last-of-type button[type="reset"]'
    );

    botaoRestaurar.addEventListener("click", () => {
        aplicarValores(padroes);

        localStorage.setItem(chave, JSON.stringify(padroes));

        alert("Configurações restauradas para o padrão!");
    });

});



